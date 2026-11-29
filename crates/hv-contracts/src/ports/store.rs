//! The Store port: the one store the Hypervibe service's modules persist
//! through (HVT-CONTROL-04, HVQ-26; `docs/implementation/control-store-plan.md`).
//!
//! A store holds three kinds of record, and every change to them is one
//! [`UnitOfWork`] that commits all or nothing:
//! - **streams**, append-only and dense: a stream's first record has stream
//!   revision 1, and an append names the stream revision it expects to
//!   follow ([`Write::Append`]);
//! - **documents**, one body per key in a collection, replaced or deleted by
//!   compare-and-set on the document's revision ([`Write::Put`],
//!   [`Write::Delete`]);
//! - **operation records**, written in the same transaction as the unit's
//!   writes, so a retry of the same [`OperationId`] answers the original
//!   commit (contract section 4, "Idempotency and writes");
//! - **outbox facts**, one outbox per store ([`Write::Fact`]): a fact is
//!   written in the same unit as the records it describes, so it exists only
//!   if that unit committed (HVS-FR-75, L23).
//!
//! # The outbox and the store feed
//!
//! Each fact is a [`Digest`] `fact_id` and an opaque body (the canonical bytes
//! of GraphLake's `GraphFact` envelope; the store never parses it). A fact
//! is stored once: a later unit that repeats its id with the same body
//! writes the rest of the unit and adds no entry, and with another body it
//! is refused [`StoreError::FactConflict`]. [`StorePort::read_outbox`] reads
//! the facts in commit order after an opaque [`OutboxCursor`]; every
//! [`OutboxPage`] names the store's [`StoreIdentity`], and says
//! `resync_required` when the facts after the cursor are no longer all
//! there: retention passed the cursor, or the store was restored (a new
//! incarnation). A read writes nothing and never waits for a commit.
//!
//! # Owner epochs and fencing
//!
//! A store holds one owner-epoch record (lock Q3; Reactor's Q4: the one
//! epoch of the fencing token). A writer opens with the store's epoch;
//! [`StorePort::take_over`] moves the record to the next epoch, which is
//! never reused, and makes the caller its holder. Every write checks the
//! epoch its writer holds against the record, and a writer whose epoch is
//! older is refused [`StoreError::Fenced`] and writes nothing.
//!
//! # Owner-released retention
//!
//! Nothing is pruned by age (HVS-FR-76). An owner writes a monotone
//! low-water mark per stream in its own unit ([`Write::Release`]): every
//! operation through that stream revision is settled and never retried.
//! [`StorePort::prune`] then removes the records of operations whose every
//! append is at or below its stream's mark, and the bodies of outbox facts
//! at or below every consumer's released mark ([`Write::ReleaseFacts`], the
//! projector's checkpoint). A pruned operation never reads as unrecorded:
//! [`StorePort::operation`] and a retry answer [`StoreError::Pruned`].
//!
//! # Witnesses
//!
//! Every commit has a store-wide [`Revision`], the commit sequence, which
//! grows by one per commit. A successful commit answers a [`Witness`]: the
//! store, its [`Generation`], the commit revision and its [`Persistence`].
//! This is the "committed journal revision" witness of BEY-7552: a status
//! never exceeds what its owner observed, and nothing reports durable merely
//! because something was emitted. Only an adapter whose commit is on stable
//! storage when it answers may say [`Persistence::Durable`]; the embedded
//! SQLite adapter does after `COMMIT` returned under `synchronous=FULL`, and
//! the in-memory adapter always says [`Persistence::Volatile`].
//!
//! Each witness also carries the adapter's declared failure model
//! ([`DurabilityCovers`], L16): which losses a commit survives. An adapter
//! declares it; it is never inferred, and `Durable` never claims more than
//! it lists ([`DurabilityCovers::admits`]).
//!
//! # Refusals
//!
//! Every [`StoreError`] except [`StoreError::Unknown`] means the call wrote
//! nothing and carries no witness. [`StoreError::Unknown`] means the outcome
//! cannot be stated, for example an error from `COMMIT` itself; it is never a
//! success, and the caller reconciles by looking the operation up
//! ([`StorePort::operation`]). A unit without an operation record can only
//! be reconciled by reading its targets, so a write that must be reconciled
//! carries one.
//!
//! # Revisions
//!
//! A document's revision is the commit revision that last wrote it. It
//! therefore never repeats, even when a document is deleted and created
//! again, so a compare-and-set cannot succeed against a different document
//! that happens to carry an old number. A restore starts a new
//! [`Generation`] and continues the commit sequence from the backup, so
//! revisions read in an earlier generation are not comparable with the
//! restored store's: a caller re-reads after a generation change.
//!
//! # Bounds
//!
//! [`StoreBounds`] holds the bounds an adapter is built with; each is a
//! constructor parameter with a documented default, written `key = default`:
//! - `store.record_max_bytes = 1048576`
//! - `store.unit_max_writes = 256`
//! - `store.list_limit = 1000`
//! - `store.page_max_bytes = 16777216`
//! - `store.outbox.fact_max_bytes = 65536`
//!
//! Stream ids, collections and keys are tokens of at most
//! [`ID_MAX_BYTES`] bytes of visible ASCII other
//! than `"` and `\` ([`crate::ident::Token`]).
//!
//! The port is feature-free and synchronous, like the other ports.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use crate::ident::{
    BoundError, BoundedVec, Digest, ID_MAX_BYTES, OperationId, PAGE_MAX_ITEMS, Token,
};

mod durability;
pub use durability::*;

/// The setting key of [`StoreBounds::record_max_bytes`].
pub const RECORD_MAX_BYTES_KEY: &str = "store.record_max_bytes";
/// The setting key of [`StoreBounds::unit_max_writes`].
pub const UNIT_MAX_WRITES_KEY: &str = "store.unit_max_writes";
/// The setting key of [`StoreBounds::list_limit`].
pub const LIST_LIMIT_KEY: &str = "store.list_limit";
/// The setting key of [`StoreBounds::page_max_bytes`].
pub const PAGE_MAX_BYTES_KEY: &str = "store.page_max_bytes";

/// `store.record_max_bytes = 1048576`.
pub const RECORD_MAX_BYTES_DEFAULT: usize = 1_048_576;
/// `store.unit_max_writes = 256`.
pub const UNIT_MAX_WRITES_DEFAULT: usize = 256;
/// `store.list_limit = 1000`.
pub const LIST_LIMIT_DEFAULT: u32 = 1000;
/// `store.page_max_bytes = 16777216`.
pub const PAGE_MAX_BYTES_DEFAULT: usize = 16_777_216;
/// The setting key of [`StoreBounds::fact_max_bytes`].
pub const FACT_MAX_BYTES_KEY: &str = "store.outbox.fact_max_bytes";
/// `store.outbox.fact_max_bytes = 65536`.
pub const FACT_MAX_BYTES_DEFAULT: usize = 65_536;
/// The largest number of facts in one outbox page on the wire.
pub const OUTBOX_PAGE_MAX_FACTS: usize = PAGE_MAX_ITEMS;
/// The hard wire ceiling for one opaque outbox fact body.
///
/// The managed setting may lower this value, but a decoder cannot read the
/// setting before it has a body, so the wire contract keeps this structural
/// ceiling as well.
pub const FACT_MAX_BYTES_CEILING: usize = FACT_MAX_BYTES_DEFAULT;
/// The longest [`OutboxCursor`], in bytes.
pub const OUTBOX_CURSOR_MAX_BYTES: usize = 1024;

macro_rules! store_name {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Token<ID_MAX_BYTES>);

        impl $name {
            /// Validate and wrap `value`: a token of at most
            /// [`ID_MAX_BYTES`](crate::ident::ID_MAX_BYTES) bytes.
            pub fn new(value: &str) -> Result<Self, BoundError> {
                Token::new(value).map(Self)
            }

            /// The validated text.
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }

        impl TryFrom<&str> for $name {
            type Error = BoundError;

            fn try_from(value: &str) -> Result<Self, BoundError> {
                Self::new(value)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

store_name!(
    /// One store, named when it is created. A restore keeps it.
    StoreId
);
store_name!(
    /// One append-only stream.
    StreamId
);
store_name!(
    /// One collection of documents.
    Collection
);
store_name!(
    /// A document's key within its collection. Keys order by their bytes.
    Key
);
store_name!(
    /// One consumer of a store's outbox feed, such as the GraphLake
    /// projector. Its released mark ([`Write::ReleaseFacts`]) is its
    /// checkpoint.
    ConsumerId
);

/// A store's incarnation. A new store starts at [`Generation::FIRST`], and
/// each restore moves to the [successor](Generation::successor), so a
/// witness names the timeline it was observed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Generation(pub u64);

impl Generation {
    /// The generation of a newly created store.
    pub const FIRST: Generation = Generation(1);

    /// The generation after this one.
    pub fn successor(self) -> Generation {
        Generation(self.0.saturating_add(1))
    }
}

/// A store's owner epoch: the one epoch of the fencing token (lock Q3,
/// Reactor's Q4). A new store starts at [`OwnerEpoch::FIRST`]; each
/// takeover moves the store's record to the
/// [successor](OwnerEpoch::successor), so an epoch is never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OwnerEpoch(pub u64);

impl OwnerEpoch {
    /// A store that no writer has ever taken, whether or not its file exists
    /// yet (H1 v2, as amended on 18 November 2026): its owner reports this in
    /// `migration status`, also for a store absent at its path. No writer's
    /// epoch is ever 0, because a store's first writer takes
    /// [`FIRST`](Self::FIRST). An absent epoch is different: it means the
    /// owner could not read its record. A present store below the migration
    /// that brings the record never reports an epoch: its owner answers
    /// none or refuses the read.
    pub const NEVER_HELD: OwnerEpoch = OwnerEpoch(0);

    /// The epoch of a newly created store.
    pub const FIRST: OwnerEpoch = OwnerEpoch(1);

    /// The epoch after this one.
    pub fn successor(self) -> OwnerEpoch {
        OwnerEpoch(self.0.saturating_add(1))
    }
}

impl fmt::Display for OwnerEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The store-wide commit sequence. An empty store is at
/// [`Revision::EMPTY`]; each commit is the successor of the one before.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Revision(pub u64);

impl Revision {
    /// The revision of a store with no commit.
    pub const EMPTY: Revision = Revision(0);

    /// The revision after this one.
    pub fn successor(self) -> Revision {
        Revision(self.0.saturating_add(1))
    }
}

/// How far a commit got when the store answered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Persistence {
    /// On stable storage: it survives a process kill and a restart. Only an
    /// adapter that observed its commit reach stable storage says this.
    Durable,
    /// Held in memory only; lost when the process ends.
    Volatile,
}

/// The losses a committed unit survives: the adapter's declared failure
/// model (L16, agreed with Rocket!). An adapter declares it and every
/// witness carries it; nothing infers it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurabilityCovers {
    /// The writing process is killed: the commit is there after a restart.
    pub process_loss: bool,
    /// The machine loses power or crashes: the commit is there after a
    /// reboot.
    pub power_loss: bool,
    /// The storage holding the store is lost: the commit is there on other
    /// storage.
    pub storage_loss: bool,
}

impl DurabilityCovers {
    /// Survives no loss: a store held in process memory.
    pub const NONE: DurabilityCovers = DurabilityCovers {
        process_loss: false,
        power_loss: false,
        storage_loss: false,
    };

    /// Whether these covers admit `persistence`. [`Persistence::Durable`]
    /// says the commit is on stable storage and survives a process kill and
    /// a restart, so it needs process and power loss covered; it never
    /// claims storage loss. [`Persistence::Volatile`] claims nothing.
    pub fn admits(&self, persistence: Persistence) -> bool {
        match persistence {
            Persistence::Durable => self.process_loss && self.power_loss,
            Persistence::Volatile => true,
        }
    }
}

/// The persistence witness of one commit (BEY-7552 J6: the committed
/// journal revision).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    /// The store that committed.
    pub store: StoreId,
    /// The store's generation when it committed.
    pub generation: Generation,
    /// The commit's revision.
    pub commit: Revision,
    /// How far the commit got.
    pub persistence: Persistence,
    /// The losses the commit survives, as the adapter declares them. It
    /// always [admits](DurabilityCovers::admits) `persistence`.
    pub covers: DurabilityCovers,
}

impl Witness {
    /// Whether the commit is on stable storage.
    pub fn is_durable(&self) -> bool {
        self.persistence == Persistence::Durable
    }
}

/// Where a store is now: its identity, its generation and its last commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreHead {
    /// The store.
    pub store: StoreId,
    /// Its current generation.
    pub generation: Generation,
    /// Its last commit, or [`Revision::EMPTY`].
    pub commit: Revision,
}

/// The exact byte length of a store creation in hexadecimal.
pub const STORE_CREATION_HEX_BYTES: usize = 32;

/// The 32 lowercase hexadecimal characters that identify one store creation.
/// Adapters mint 128 random bits once; this pure type only validates spelling.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct StoreCreation(Token<STORE_CREATION_HEX_BYTES>);

impl StoreCreation {
    /// Refuse any spelling other than exactly 32 lowercase hexadecimal characters.
    pub fn new(value: &str) -> Result<Self, BoundError> {
        let token = Token::new(value)?;
        if value.len() != STORE_CREATION_HEX_BYTES
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(BoundError::Alphabet {
                alphabet: "32 lowercase hexadecimal characters",
                byte_or_char: "a noncanonical store creation".to_owned(),
            });
        }
        Ok(Self(token))
    }

    /// The validated spelling.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl<'de> Deserialize<'de> for StoreCreation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = Token::<STORE_CREATION_HEX_BYTES>::deserialize(deserializer)?;
        Self::new(token.as_str()).map_err(de::Error::custom)
    }
}

/// A reader identifies a store by (`store_id`, `creation`, `incarnation`).
/// A changed creation means a different store even if every other member matches.
/// Every outbox page also carries the current owner epoch.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreIdentity {
    /// The random identity minted once for this creation, preserved by restore.
    pub creation: StoreCreation,
    /// The store.
    pub store_id: StoreId,
    /// Its incarnation: the store [`Generation`], which a restore moves on.
    pub incarnation: Generation,
    /// The store's owner-epoch record.
    pub owner_epoch: OwnerEpoch,
}

/// A position in one store's outbox feed: opaque, at most
/// [`OUTBOX_CURSOR_MAX_BYTES`] bytes of visible ASCII. Its encoding is the
/// adapter's; a later fact always has a later position.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OutboxCursor(Token<OUTBOX_CURSOR_MAX_BYTES>);

impl OutboxCursor {
    /// Validate and wrap `value`.
    pub fn new(value: &str) -> Result<Self, BoundError> {
        Token::new(value).map(Self)
    }

    /// The cursor's text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for OutboxCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn serialize_outbox_body<S>(body: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if body.len() > FACT_MAX_BYTES_CEILING {
        return Err(serde::ser::Error::custom(format!(
            "outbox fact body exceeds {FACT_MAX_BYTES_CEILING} bytes"
        )));
    }
    body.serialize(serializer)
}

struct OutboxBodyVisitor;

impl<'de> Visitor<'de> for OutboxBodyVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "an array of at most {FACT_MAX_BYTES_CEILING} bytes"
        )
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let hint = sequence.size_hint().unwrap_or(0);
        if hint > FACT_MAX_BYTES_CEILING {
            return Err(de::Error::custom(format!(
                "outbox fact body exceeds {FACT_MAX_BYTES_CEILING} bytes"
            )));
        }
        let mut body = Vec::with_capacity(hint);
        while let Some(byte) = sequence.next_element::<u8>()? {
            if body.len() == FACT_MAX_BYTES_CEILING {
                return Err(de::Error::custom(format!(
                    "outbox fact body exceeds {FACT_MAX_BYTES_CEILING} bytes"
                )));
            }
            body.push(byte);
        }
        Ok(body)
    }
}

fn deserialize_outbox_body<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_seq(OutboxBodyVisitor)
}

/// One fact of the outbox feed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxFact {
    /// The fact's identity: a redelivery is the same fact.
    pub fact_id: Digest,
    /// The fact's position: pass it as `after` to read on from it, or
    /// release through it ([`Write::ReleaseFacts`]).
    pub cursor: OutboxCursor,
    /// The commit that wrote it.
    pub commit: Revision,
    /// The opaque body, as written.
    #[serde(
        serialize_with = "serialize_outbox_body",
        deserialize_with = "deserialize_outbox_body"
    )]
    pub body: Vec<u8>,
}

/// One page of the outbox feed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxPage {
    /// The facts after the cursor, in order. Empty when the reader is at
    /// the head, and when `resync_required`.
    pub facts: BoundedVec<OutboxFact, OUTBOX_PAGE_MAX_FACTS>,
    /// Where the next read starts: the last fact's cursor, the cursor read
    /// after when there is none, or, when `resync_required`, the oldest
    /// position the store still holds every fact after.
    pub next: OutboxCursor,
    /// The position of the store's last fact. A reader whose `next` is the
    /// head has read everything.
    pub head: OutboxCursor,
    /// The store the page was read from.
    pub store: StoreIdentity,
    /// The facts after the cursor are not all there: retention passed it,
    /// or it names another incarnation or a position past the head. The
    /// reader rebuilds from the owner's records, then reads on from `next`.
    pub resync_required: bool,
}

/// What one [`StorePort::prune`] removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneReport {
    /// Operation records removed.
    pub operations: u64,
    /// Outbox fact bodies removed.
    pub facts: u64,
    /// Whether released records remain: another prune removes more.
    pub more: bool,
}

/// One write of a unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Write {
    /// Append records to a stream whose head is `expected`. The records get
    /// stream revisions `expected + 1` onwards, in order.
    Append {
        /// The stream.
        stream: StreamId,
        /// The stream revision the append follows: 0 for an empty stream.
        expected: u64,
        /// The records, at least one.
        records: Vec<Vec<u8>>,
    },
    /// Create or replace a document.
    Put {
        /// The collection.
        collection: Collection,
        /// The key.
        key: Key,
        /// The document's current revision, or `None` when it must not
        /// exist.
        expected: Option<u64>,
        /// The new body.
        body: Vec<u8>,
    },
    /// Delete a document.
    Delete {
        /// The collection.
        collection: Collection,
        /// The key.
        key: Key,
        /// The document's current revision.
        expected: u64,
    },
    /// Publish a fact in the store's outbox, in this unit: it exists only if
    /// the unit commits. A fact already stored under `fact_id` with the same
    /// body adds no entry; with another body the unit is refused
    /// [`StoreError::FactConflict`].
    Fact {
        /// The fact's identity.
        fact_id: Digest,
        /// The opaque body (GraphLake's canonical `GraphFact` bytes); at
        /// most `store.outbox.fact_max_bytes`.
        body: Vec<u8>,
    },
    /// Move `stream`'s low-water mark to `through`: every operation through
    /// that stream revision is settled and is never retried (HVS-FR-76). A
    /// mark only moves up, and only to a revision the stream held before
    /// this unit.
    Release {
        /// The stream.
        stream: StreamId,
        /// The new mark, a stream revision of at least 1.
        through: u64,
    },
    /// Move `consumer`'s released mark in the outbox to `through`: the
    /// consumer has every fact through it (the projector's checkpoint). A
    /// mark only moves up, and only to a fact stored before this unit.
    ReleaseFacts {
        /// The consumer.
        consumer: ConsumerId,
        /// A cursor this store's feed answered in its current incarnation.
        through: OutboxCursor,
    },
}

impl Write {
    /// How many writes this counts as against `store.unit_max_writes`: one
    /// per appended record, one per any other write.
    pub fn count(&self) -> usize {
        match self {
            Write::Append { records, .. } => records.len(),
            Write::Put { .. }
            | Write::Delete { .. }
            | Write::Fact { .. }
            | Write::Release { .. }
            | Write::ReleaseFacts { .. } => 1,
        }
    }
}

/// The operation a unit records, so a retry answers the original commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRecordIn {
    /// The operation.
    pub id: OperationId,
    /// The caller's digest of the operation's canonical payload. A retry
    /// with the same id and digest is answered from the record; the same id
    /// with another digest is refused.
    pub digest: Digest,
    /// The caller's encoded result, answered again on every replay.
    pub result: Vec<u8>,
}

/// Writes that commit all or nothing, with an optional operation record
/// written in the same transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitOfWork {
    /// The writes, applied in order.
    pub writes: Vec<Write>,
    /// The operation the unit records.
    pub operation: Option<OperationRecordIn>,
}

impl UnitOfWork {
    /// A unit of these writes, recording no operation.
    pub fn new(writes: Vec<Write>) -> Self {
        Self {
            writes,
            operation: None,
        }
    }

    /// The same unit, recording `operation`.
    pub fn with_operation(mut self, operation: OperationRecordIn) -> Self {
        self.operation = Some(operation);
        self
    }

    /// How many writes the unit counts as against `store.unit_max_writes`.
    pub fn write_count(&self) -> usize {
        self.writes.iter().map(Write::count).sum()
    }

    /// Check the unit's shape and bounds before anything is written. Every
    /// adapter calls this first, so every adapter refuses the same units:
    /// - a unit with no write and no operation record, an append with no
    ///   record, and a unit that appends to one stream, writes one document,
    ///   publishes one fact, or releases one stream or one consumer twice are
    ///   [`StoreError::Invalid`], as is a release through revision 0;
    /// - more writes than `store.unit_max_writes`, a record, body or
    ///   operation result longer than `store.record_max_bytes`, and a fact
    ///   body longer than `store.outbox.fact_max_bytes`, are
    ///   [`StoreError::TooLarge`].
    pub fn check(&self, bounds: &StoreBounds) -> Result<(), StoreError> {
        if self.writes.is_empty() && self.operation.is_none() {
            return Err(StoreError::Invalid {
                reason: "the unit has no write and no operation record".to_owned(),
            });
        }
        let count = self.write_count();
        if count > bounds.unit_max_writes {
            return Err(StoreError::too_large(
                UNIT_MAX_WRITES_KEY,
                bounds.unit_max_writes,
                count,
            ));
        }
        let mut streams = BTreeSet::new();
        let mut documents = BTreeSet::new();
        let mut facts = BTreeSet::new();
        let mut released = BTreeSet::new();
        let mut consumers = BTreeSet::new();
        for write in &self.writes {
            match write {
                Write::Append {
                    stream, records, ..
                } => {
                    if records.is_empty() {
                        return Err(StoreError::Invalid {
                            reason: format!("the append to stream {stream} carries no record"),
                        });
                    }
                    if !streams.insert(stream) {
                        return Err(StoreError::Invalid {
                            reason: format!("the unit appends to stream {stream} twice"),
                        });
                    }
                    for record in records {
                        bounds.check_record(record.len())?;
                    }
                }
                Write::Put {
                    collection,
                    key,
                    body,
                    ..
                } => {
                    if !documents.insert((collection, key)) {
                        return Err(StoreError::Invalid {
                            reason: format!("the unit writes document {collection}/{key} twice"),
                        });
                    }
                    bounds.check_record(body.len())?;
                }
                Write::Delete {
                    collection, key, ..
                } => {
                    if !documents.insert((collection, key)) {
                        return Err(StoreError::Invalid {
                            reason: format!("the unit writes document {collection}/{key} twice"),
                        });
                    }
                }
                Write::Fact { fact_id, body } => {
                    if !facts.insert(fact_id) {
                        return Err(StoreError::Invalid {
                            reason: format!("the unit publishes fact {fact_id} twice"),
                        });
                    }
                    bounds.check_fact(body.len())?;
                }
                Write::Release { stream, through } => {
                    if *through == 0 {
                        return Err(StoreError::Invalid {
                            reason: format!("a release of stream {stream} names revision 0"),
                        });
                    }
                    if !released.insert(stream) {
                        return Err(StoreError::Invalid {
                            reason: format!("the unit releases stream {stream} twice"),
                        });
                    }
                }
                Write::ReleaseFacts { consumer, .. } => {
                    if !consumers.insert(consumer) {
                        return Err(StoreError::Invalid {
                            reason: format!("the unit releases consumer {consumer} twice"),
                        });
                    }
                }
            }
        }
        if let Some(operation) = &self.operation {
            bounds.check_record(operation.result.len())?;
        }
        Ok(())
    }
}

/// The stream revisions one append received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamRevisions {
    /// The stream.
    pub stream: StreamId,
    /// The first appended record's stream revision.
    pub first: u64,
    /// The last appended record's stream revision: the stream's new head.
    pub last: u64,
}

/// The revision one put or delete left a document at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentRevision {
    /// The collection.
    pub collection: Collection,
    /// The key.
    pub key: Key,
    /// The document's new revision (the commit's), or `None` when the unit
    /// deleted it.
    pub revision: Option<u64>,
}

/// What a commit did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Committed {
    /// The commit's witness. A replay answers the original commit's.
    pub witness: Witness,
    /// One entry per append, in the unit's order.
    pub stream_revisions: Vec<StreamRevisions>,
    /// One entry per put or delete, in the unit's order.
    pub document_revisions: Vec<DocumentRevision>,
    /// Whether this answer comes from an earlier commit of the same
    /// operation: nothing was written by this call.
    pub replayed: bool,
    /// The operation's recorded result, when the unit recorded one.
    pub result: Option<Vec<u8>>,
}

impl Committed {
    /// The same commit, answered as a replay.
    pub fn replay(mut self) -> Committed {
        self.replayed = true;
        self
    }
}

/// One record of a stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamEntry {
    /// The record's stream revision.
    pub revision: u64,
    /// The commit that appended it.
    pub commit: Revision,
    /// The record.
    pub body: Vec<u8>,
}

/// One document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    /// The key.
    pub key: Key,
    /// The commit revision that last wrote it.
    pub revision: u64,
    /// The body.
    pub body: Vec<u8>,
}

/// One page of a collection, in the order of the read that answered it:
/// key order from [`StorePort::list`], reverse key order from
/// [`StorePort::list_descending`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    /// The documents.
    pub documents: Vec<Document>,
    /// Whether more documents follow the last one in the order of the read
    /// that answered the page: the next page starts after the last key of a
    /// [`StorePort::list`] page, and before the last key of a
    /// [`StorePort::list_descending`] page.
    pub truncated: bool,
}

/// The bounds a store is built with (see the module documentation for the
/// setting keys and defaults).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreBounds {
    /// The longest stream record, document body or operation result, in
    /// bytes. `store.record_max_bytes = 1048576`.
    pub record_max_bytes: usize,
    /// The most writes one unit may count ([`Write::count`]).
    /// `store.unit_max_writes = 256`.
    pub unit_max_writes: usize,
    /// The largest `limit` of a stream read or a collection page.
    /// `store.list_limit = 1000`.
    pub list_limit: u32,
    /// The most body bytes one read answers. A page stops before the entry
    /// that would pass it, but always holds at least one entry.
    /// `store.page_max_bytes = 16777216`.
    pub page_max_bytes: usize,
    /// The longest outbox fact body, in bytes. A fact carries pointers,
    /// never content. `store.outbox.fact_max_bytes = 65536`.
    pub fact_max_bytes: usize,
}

impl Default for StoreBounds {
    fn default() -> Self {
        Self {
            record_max_bytes: RECORD_MAX_BYTES_DEFAULT,
            unit_max_writes: UNIT_MAX_WRITES_DEFAULT,
            list_limit: LIST_LIMIT_DEFAULT,
            page_max_bytes: PAGE_MAX_BYTES_DEFAULT,
            fact_max_bytes: FACT_MAX_BYTES_DEFAULT,
        }
    }
}

impl StoreBounds {
    /// Refuse a record, body or result longer than `store.record_max_bytes`.
    pub fn check_record(&self, len: usize) -> Result<(), StoreError> {
        if len > self.record_max_bytes {
            return Err(StoreError::too_large(
                RECORD_MAX_BYTES_KEY,
                self.record_max_bytes,
                len,
            ));
        }
        Ok(())
    }

    /// Refuse a fact body longer than `store.outbox.fact_max_bytes`.
    pub fn check_fact(&self, len: usize) -> Result<(), StoreError> {
        if len > self.fact_max_bytes {
            return Err(StoreError::too_large(
                FACT_MAX_BYTES_KEY,
                self.fact_max_bytes,
                len,
            ));
        }
        Ok(())
    }

    /// Refuse a read `limit` outside `1..=store.list_limit`. A limit is
    /// refused, never clamped.
    pub fn check_limit(&self, limit: u32) -> Result<(), StoreError> {
        if limit == 0 || limit > self.list_limit {
            return Err(StoreError::Invalid {
                reason: format!(
                    "limit {limit} is outside 1..={} ({LIST_LIMIT_KEY})",
                    self.list_limit
                ),
            });
        }
        Ok(())
    }
}

/// The record a compare-and-set missed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// A stream.
    Stream {
        /// The stream.
        stream: StreamId,
    },
    /// A document.
    Document {
        /// The collection.
        collection: Collection,
        /// The key.
        key: Key,
    },
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Stream { stream } => write!(f, "stream {stream}"),
            Target::Document { collection, key } => write!(f, "document {collection}/{key}"),
        }
    }
}

/// Why a store call did not succeed. Every variant but
/// [`StoreError::Unknown`] means the call wrote nothing.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StoreError {
    /// A writing connection opened below its declared durability profile.
    #[error("store setting {setting} requires {required}, found {found}")]
    BelowProfile {
        /// The setting that refused the open.
        setting: StoreSetting,
        /// The required value.
        required: crate::ident::Name,
        /// The value read back, or unknown when it is not a bounded token.
        found: crate::ident::Name,
    },
    /// A compare-and-set missed; nothing was written. For a stream,
    /// `expected` and `current` are heads; for a document, revisions, with
    /// `None` meaning absent.
    #[error("{what} is at {current:?}, not the expected {expected:?}; nothing was written")]
    Conflict {
        /// The record whose revision differed.
        what: Target,
        /// The revision the unit expected.
        expected: Option<u64>,
        /// The revision the store holds.
        current: Option<u64>,
    },
    /// The operation is recorded with another payload digest; nothing was
    /// written.
    #[error("operation {id} is recorded with another payload; nothing was written")]
    OperationConflict {
        /// The operation.
        id: OperationId,
    },
    /// A bound refused the call; nothing was written.
    #[error("{len} exceeds {bound} = {max}; nothing was written")]
    TooLarge {
        /// The bound's setting key, such as `store.record_max_bytes`.
        bound: String,
        /// The bound.
        max: u64,
        /// The refused size or count.
        len: u64,
    },
    /// The unit or read is malformed (see [`UnitOfWork::check`]); nothing
    /// was written.
    #[error("refused: {reason}; nothing was written")]
    Invalid {
        /// Why.
        reason: String,
    },
    /// The store failed before the commit point; nothing was written and
    /// there is no witness.
    #[error("the store failed before committing: {reason}; nothing was written")]
    Failed {
        /// Why.
        reason: String,
    },
    /// The outcome cannot be stated: the unit may or may not have
    /// committed. Never a success; the caller reconciles by
    /// [`StorePort::operation`].
    #[error("the outcome is unknown: {reason}")]
    Unknown {
        /// Why.
        reason: String,
    },
    /// The store cannot be reached now (it is locked by another process,
    /// missing, or the key does not open it); nothing was written.
    #[error("the store is unavailable: {reason}")]
    Unavailable {
        /// Why.
        reason: String,
    },
    /// The store's contents are damaged or not what this build reads;
    /// nothing was written.
    #[error("the store is corrupt: {reason}")]
    Corrupt {
        /// Why.
        reason: String,
    },
    /// The writer's owner epoch is older than the store's record: another
    /// writer took the store over. Nothing was written; only a takeover
    /// ([`StorePort::take_over`]) lets this handle write again.
    #[error("the store is owned at epoch {epoch}, after this writer's; nothing was written")]
    Fenced {
        /// The store's owner epoch.
        epoch: OwnerEpoch,
    },
    /// The fact is stored with another body; nothing was written.
    #[error("fact {fact_id} is stored with another body; nothing was written")]
    FactConflict {
        /// The fact.
        fact_id: Digest,
    },
    /// The operation was recorded, then pruned after its owner released it:
    /// it is settled, never unrecorded, and must not be retried. Nothing
    /// was written.
    #[error("operation {id} was released and pruned; nothing was written")]
    Pruned {
        /// The operation.
        id: OperationId,
    },
    /// This store does not serve the method; nothing was read and nothing
    /// was written. It is what the provided body of a method added to the
    /// port answers, so a wrapper or a double that does not forward the
    /// method refuses by name and never answers another method's result
    /// under it. It says the STORE cannot, never that the caller asked badly
    /// ([`StoreError::Invalid`]) or that a retry may pass
    /// ([`StoreError::Unavailable`]).
    #[error("this store does not serve {method}; nothing was read")]
    Unsupported {
        /// The port method, by its name.
        method: crate::ident::Name,
    },
}

/// The name [`StoreError::Unsupported`] carries for
/// [`StorePort::list_descending`].
pub const LIST_DESCENDING_METHOD: &str = "list_descending";

impl StoreError {
    /// A [`StoreError::TooLarge`] for the bound `bound`.
    pub fn too_large(bound: &str, max: usize, len: usize) -> StoreError {
        StoreError::TooLarge {
            bound: bound.to_owned(),
            max: u64::try_from(max).unwrap_or(u64::MAX),
            len: u64::try_from(len).unwrap_or(u64::MAX),
        }
    }

    /// Whether the call is known to have written nothing: every refusal but
    /// [`StoreError::Unknown`].
    pub fn wrote_nothing(&self) -> bool {
        !matches!(self, StoreError::Unknown { .. })
    }

    /// A [`StoreError::Unsupported`] for the port method `method`. Every
    /// name this crate passes is a valid token (a test pins each); a text
    /// that is not one is refused [`StoreError::Invalid`], so the call still
    /// refuses and reads nothing.
    pub fn unsupported(method: &'static str) -> StoreError {
        match crate::ident::Name::new(method) {
            Ok(method) => StoreError::Unsupported { method },
            Err(_) => StoreError::Invalid {
                reason: format!("this store does not serve {method}"),
            },
        }
    }
}

/// The store port (HVT-CONTROL-04). Every call is synchronous.
pub trait StorePort {
    /// Commit one unit, all or nothing. A unit whose operation is already
    /// recorded with the same digest writes nothing and answers the original
    /// commit with `replayed: true`, even when its compare-and-sets would now
    /// miss; with another digest it is [`StoreError::OperationConflict`].
    fn commit(&mut self, unit: UnitOfWork) -> Result<Committed, StoreError>;

    /// The store's identity, generation and last commit.
    fn head(&self) -> Result<StoreHead, StoreError>;

    /// Up to `limit` records of `stream` after stream revision `after`, in
    /// order. A page also stops at `store.page_max_bytes`, so fewer than
    /// `limit` records does not mean the end: a reader pages until it reaches
    /// [`StorePort::stream_head`].
    fn read_stream(
        &self,
        stream: &StreamId,
        after: u64,
        limit: u32,
    ) -> Result<Vec<StreamEntry>, StoreError>;

    /// The stream's last revision, or 0 when it has no record.
    fn stream_head(&self, stream: &StreamId) -> Result<u64, StoreError>;

    /// The document, or `None`.
    fn get(&self, collection: &Collection, key: &Key) -> Result<Option<Document>, StoreError>;

    /// Up to `limit` documents of `collection` with keys after `after_key`,
    /// in key order.
    fn list(
        &self,
        collection: &Collection,
        after_key: Option<&Key>,
        limit: u32,
    ) -> Result<Page, StoreError>;

    /// Up to `limit` documents of `collection` with keys before `before_key`
    /// (`None`: from the last key), in descending key order. The same limit
    /// and byte bounds as [`StorePort::list`]. [`Page::truncated`] says that
    /// more documents stand before the page's last one: the next page starts
    /// before its key, the smallest key the page returned.
    ///
    /// The provided body reads nothing and refuses
    /// [`StoreError::Unsupported`] with [`LIST_DESCENDING_METHOD`]: a store
    /// adapter implements the read, and a wrapper that reads through it
    /// forwards it. A wrapper or a double that does neither refuses by name
    /// and can never answer the ascending order under this method (the
    /// conversation list read newest first, VIBE-3848, 27 November 2026).
    fn list_descending(
        &self,
        collection: &Collection,
        before_key: Option<&Key>,
        limit: u32,
    ) -> Result<Page, StoreError> {
        let _ = (collection, before_key, limit);
        Err(StoreError::unsupported(LIST_DESCENDING_METHOD))
    }

    /// The commit that recorded `id`, answered as a replay (`replayed:
    /// true`), or `None` when no commit recorded it. An operation whose
    /// record was pruned answers [`StoreError::Pruned`], never `None`.
    fn operation(&self, id: &OperationId) -> Result<Option<Committed>, StoreError>;

    /// The losses this adapter's commits survive, as it declares them; the
    /// same covers every witness carries.
    fn covers(&self) -> DurabilityCovers;

    /// The store's identity, incarnation and owner-epoch record.
    fn identity(&self) -> Result<StoreIdentity, StoreError>;

    /// The owner epoch this writer holds: the one it opened with, or its
    /// last takeover's. A write is fenced when the store's record is later.
    fn owner_epoch(&self) -> OwnerEpoch;

    /// Take the store over: move its owner-epoch record to the next epoch
    /// and hold it. Every writer holding an earlier epoch is fenced from
    /// now on. Answers the new epoch.
    fn take_over(&mut self) -> Result<OwnerEpoch, StoreError>;

    /// Up to `limit` outbox facts after `after` (`None`: from the start), in
    /// order. A page also stops at `store.page_max_bytes`. A read writes
    /// nothing and never waits for a commit. A cursor of another store is
    /// [`StoreError::Invalid`].
    fn read_outbox(
        &self,
        after: Option<&OutboxCursor>,
        limit: u32,
    ) -> Result<OutboxPage, StoreError>;

    /// Remove up to `limit` released records: the records of operations
    /// whose every append is at or below its stream's low-water mark (an
    /// operation that appended to no stream is never pruned), and the bodies
    /// of outbox facts at or below every consumer's released mark (none
    /// while no consumer has released). Nothing is removed by age. A fenced
    /// writer prunes nothing.
    fn prune(&mut self, limit: u32) -> Result<PruneReport, StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(name: &str) -> StreamId {
        StreamId::new(name).expect("a stream id")
    }

    fn collection(name: &str) -> Collection {
        Collection::new(name).expect("a collection")
    }

    fn key(name: &str) -> Key {
        Key::new(name).expect("a key")
    }

    /// A store that serves nothing: every required method refuses, and no
    /// provided method is overridden.
    struct Bare;

    fn bare<T>() -> Result<T, StoreError> {
        Err(StoreError::Failed {
            reason: "a bare double".to_owned(),
        })
    }

    impl StorePort for Bare {
        fn commit(&mut self, _unit: UnitOfWork) -> Result<Committed, StoreError> {
            bare()
        }
        fn head(&self) -> Result<StoreHead, StoreError> {
            bare()
        }
        fn read_stream(
            &self,
            _stream: &StreamId,
            _after: u64,
            _limit: u32,
        ) -> Result<Vec<StreamEntry>, StoreError> {
            bare()
        }
        fn stream_head(&self, _stream: &StreamId) -> Result<u64, StoreError> {
            bare()
        }
        fn get(
            &self,
            _collection: &Collection,
            _key: &Key,
        ) -> Result<Option<Document>, StoreError> {
            bare()
        }
        fn list(
            &self,
            _collection: &Collection,
            _after_key: Option<&Key>,
            _limit: u32,
        ) -> Result<Page, StoreError> {
            bare()
        }
        fn operation(&self, _id: &OperationId) -> Result<Option<Committed>, StoreError> {
            bare()
        }
        fn covers(&self) -> DurabilityCovers {
            DurabilityCovers::NONE
        }
        fn identity(&self) -> Result<StoreIdentity, StoreError> {
            bare()
        }
        fn owner_epoch(&self) -> OwnerEpoch {
            OwnerEpoch::FIRST
        }
        fn take_over(&mut self) -> Result<OwnerEpoch, StoreError> {
            bare()
        }
        fn read_outbox(
            &self,
            _after: Option<&OutboxCursor>,
            _limit: u32,
        ) -> Result<OutboxPage, StoreError> {
            bare()
        }
        fn prune(&mut self, _limit: u32) -> Result<PruneReport, StoreError> {
            bare()
        }
    }

    /// A store that does not override the descending list refuses it by the
    /// method's name, reads nothing, and never answers the ascending list
    /// under it; the refusal is a variant of its own and round-trips.
    #[test]
    fn a_store_without_the_descending_list_refuses_it_by_name() {
        let refused = Bare.list_descending(&collection("docs"), None, 10);
        let wanted = StoreError::Unsupported {
            method: crate::ident::Name::new("list_descending").expect("a name"),
        };
        println!("OBSERVED {refused:?}");
        assert_eq!(LIST_DESCENDING_METHOD, "list_descending");
        assert_eq!(refused, Err(wanted.clone()));
        assert_eq!(StoreError::unsupported(LIST_DESCENDING_METHOD), wanted);
        assert!(wanted.wrote_nothing());
        assert_eq!(
            wanted.to_string(),
            "this store does not serve list_descending; nothing was read"
        );
        let wire = serde_json::to_value(&wanted).expect("it encodes");
        assert_eq!(
            wire,
            serde_json::json!({ "unsupported": { "method": "list_descending" } })
        );
        assert_eq!(
            serde_json::from_value::<StoreError>(wire).expect("it decodes"),
            wanted
        );
        // A text that is no token still refuses, as the caller's own fault
        // would: nothing is read either way.
        assert!(matches!(
            StoreError::unsupported("not a token"),
            StoreError::Invalid { .. }
        ));
    }

    #[test]
    fn the_default_bounds_are_the_documented_ones() {
        let bounds = StoreBounds::default();
        assert_eq!(bounds.record_max_bytes, 1_048_576);
        assert_eq!(bounds.unit_max_writes, 256);
        assert_eq!(bounds.list_limit, 1000);
        assert_eq!(bounds.page_max_bytes, 16_777_216);
        assert_eq!(bounds.fact_max_bytes, 65_536);
    }

    #[test]
    fn names_are_bounded_tokens() {
        assert!(StreamId::new(&"s".repeat(128)).is_ok());
        assert!(matches!(
            StreamId::new(&"s".repeat(129)),
            Err(BoundError::TooLong { max: 128, len: 129 })
        ));
        assert!(Key::new("").is_err());
        assert!(Key::new("a b").is_err());
        assert!(Collection::new("a\"b").is_err());
        let decoded: Result<StoreId, _> = serde_json::from_str("\"bad\\\\id\"");
        assert!(decoded.is_err(), "decoding checks the bound too");
    }

    #[test]
    fn a_unit_counts_one_write_per_record() {
        let unit = UnitOfWork::new(vec![
            Write::Append {
                stream: stream("s"),
                expected: 0,
                records: vec![vec![1], vec![2], vec![3]],
            },
            Write::Delete {
                collection: collection("c"),
                key: key("k"),
                expected: 4,
            },
        ]);
        assert_eq!(unit.write_count(), 4);
    }

    #[test]
    fn check_refuses_malformed_units() {
        let bounds = StoreBounds::default();
        assert!(matches!(
            UnitOfWork::default().check(&bounds),
            Err(StoreError::Invalid { .. })
        ));
        let empty_append = UnitOfWork::new(vec![Write::Append {
            stream: stream("s"),
            expected: 0,
            records: Vec::new(),
        }]);
        assert!(matches!(
            empty_append.check(&bounds),
            Err(StoreError::Invalid { .. })
        ));
        let twice = UnitOfWork::new(vec![
            Write::Put {
                collection: collection("c"),
                key: key("k"),
                expected: None,
                body: Vec::new(),
            },
            Write::Delete {
                collection: collection("c"),
                key: key("k"),
                expected: 1,
            },
        ]);
        assert!(matches!(
            twice.check(&bounds),
            Err(StoreError::Invalid { .. })
        ));
    }

    #[test]
    fn check_refuses_oversized_units_naming_the_bound() {
        let bounds = StoreBounds {
            record_max_bytes: 4,
            unit_max_writes: 2,
            list_limit: 10,
            page_max_bytes: 100,
            fact_max_bytes: 3,
        };
        let big = UnitOfWork::new(vec![Write::Append {
            stream: stream("s"),
            expected: 0,
            records: vec![vec![0; 5]],
        }]);
        assert_eq!(
            big.check(&bounds),
            Err(StoreError::TooLarge {
                bound: RECORD_MAX_BYTES_KEY.to_owned(),
                max: 4,
                len: 5,
            })
        );
        let many = UnitOfWork::new(vec![Write::Append {
            stream: stream("s"),
            expected: 0,
            records: vec![vec![0]; 3],
        }]);
        assert_eq!(
            many.check(&bounds),
            Err(StoreError::TooLarge {
                bound: UNIT_MAX_WRITES_KEY.to_owned(),
                max: 2,
                len: 3,
            })
        );
        assert!(bounds.check_limit(0).is_err());
        assert!(bounds.check_limit(10).is_ok());
        assert!(bounds.check_limit(11).is_err());
        let fact = UnitOfWork::new(vec![Write::Fact {
            fact_id: fact_id(1),
            body: vec![0; 4],
        }]);
        assert_eq!(
            fact.check(&bounds),
            Err(StoreError::TooLarge {
                bound: FACT_MAX_BYTES_KEY.to_owned(),
                max: 3,
                len: 4,
            })
        );
    }

    fn fact_id(byte: u8) -> Digest {
        Digest::new(&format!("sha256:{}", format!("{byte:02x}").repeat(32))).expect("a digest")
    }

    #[test]
    fn check_refuses_repeated_facts_and_releases() {
        let bounds = StoreBounds::default();
        let fact = |byte| Write::Fact {
            fact_id: fact_id(byte),
            body: vec![byte],
        };
        let release = |through| Write::Release {
            stream: stream("s"),
            through,
        };
        let cursor = OutboxCursor::new("c").expect("a cursor");
        let consumer = ConsumerId::new("projector").expect("a consumer");
        let release_facts = || Write::ReleaseFacts {
            consumer: consumer.clone(),
            through: cursor.clone(),
        };
        let invalid = |writes: Vec<Write>| {
            matches!(
                UnitOfWork::new(writes).check(&bounds),
                Err(StoreError::Invalid { .. })
            )
        };
        assert!(invalid(vec![fact(1), fact(1)]));
        assert!(invalid(vec![release(1), release(2)]));
        assert!(invalid(vec![release(0)]));
        assert!(invalid(vec![release_facts(), release_facts()]));
        let fine = UnitOfWork::new(vec![
            fact(1),
            fact(2),
            release(3),
            release_facts(),
            Write::Append {
                stream: stream("s"),
                expected: 3,
                records: vec![vec![1]],
            },
        ]);
        assert_eq!(fine.check(&bounds), Ok(()));
        assert_eq!(fine.write_count(), 5);
    }

    #[test]
    fn durable_never_claims_more_than_its_covers() {
        let disk = DurabilityCovers {
            process_loss: true,
            power_loss: true,
            storage_loss: false,
        };
        assert!(disk.admits(Persistence::Durable));
        assert!(disk.admits(Persistence::Volatile));
        assert!(!DurabilityCovers::NONE.admits(Persistence::Durable));
        assert!(DurabilityCovers::NONE.admits(Persistence::Volatile));
        let process_only = DurabilityCovers {
            process_loss: true,
            ..DurabilityCovers::NONE
        };
        assert!(!process_only.admits(Persistence::Durable));
    }

    #[test]
    fn cursors_and_epochs_are_bounded_and_ordered() {
        assert!(OutboxCursor::new(&"c".repeat(OUTBOX_CURSOR_MAX_BYTES)).is_ok());
        assert!(OutboxCursor::new(&"c".repeat(OUTBOX_CURSOR_MAX_BYTES + 1)).is_err());
        assert!(OutboxCursor::new("").is_err());
        assert!(OwnerEpoch::FIRST.successor() > OwnerEpoch::FIRST);
        assert!(
            StoreError::Fenced {
                epoch: OwnerEpoch(2)
            }
            .wrote_nothing()
        );
        assert!(
            StoreError::Pruned {
                id: OperationId::new("0190a000-0000-7000-8000-000000000001").expect("an id"),
            }
            .wrote_nothing()
        );
    }

    #[test]
    fn only_unknown_leaves_the_outcome_open() {
        assert!(!StoreError::Unknown { reason: "x".into() }.wrote_nothing());
        assert!(StoreError::Failed { reason: "x".into() }.wrote_nothing());
        assert!(
            StoreError::Conflict {
                what: Target::Stream {
                    stream: stream("s")
                },
                expected: Some(0),
                current: Some(1),
            }
            .wrote_nothing()
        );
    }

    #[test]
    fn a_witness_round_trips_through_json() {
        let witness = Witness {
            store: StoreId::new("store-1").expect("an id"),
            generation: Generation::FIRST,
            commit: Revision(7),
            persistence: Persistence::Durable,
            covers: DurabilityCovers {
                process_loss: true,
                power_loss: true,
                storage_loss: false,
            },
        };
        let text = serde_json::to_string(&witness).expect("encodes");
        assert_eq!(
            text,
            r#"{"store":"store-1","generation":1,"commit":7,"persistence":"durable","covers":{"process_loss":true,"power_loss":true,"storage_loss":false}}"#
        );
        let back: Witness = serde_json::from_str(&text).expect("decodes");
        assert_eq!(back, witness);
        assert!(back.is_durable());
    }
}
