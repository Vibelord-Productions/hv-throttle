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
//!   commit (contract section 4, "Idempotency and writes").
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
//!
//! Stream ids, collections and keys are tokens of at most
//! [`ID_MAX_BYTES`](crate::ident::ID_MAX_BYTES) bytes of visible ASCII other
//! than `"` and `\` ([`crate::ident::Token`]).
//!
//! The port is feature-free and synchronous, like the other ports.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundError, Digest, ID_MAX_BYTES, OperationId, Token};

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
}

impl Write {
    /// How many writes this counts as against `store.unit_max_writes`: one
    /// per appended record, one per put or delete.
    pub fn count(&self) -> usize {
        match self {
            Write::Append { records, .. } => records.len(),
            Write::Put { .. } | Write::Delete { .. } => 1,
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
    ///   record, and a unit that names one stream or one document twice are
    ///   [`StoreError::Invalid`];
    /// - more writes than `store.unit_max_writes`, and a record, body or
    ///   operation result longer than `store.record_max_bytes`, are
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

/// One page of a collection, in key order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    /// The documents.
    pub documents: Vec<Document>,
    /// Whether more documents follow the last one: the next page starts
    /// after its key.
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
}

impl Default for StoreBounds {
    fn default() -> Self {
        Self {
            record_max_bytes: RECORD_MAX_BYTES_DEFAULT,
            unit_max_writes: UNIT_MAX_WRITES_DEFAULT,
            list_limit: LIST_LIMIT_DEFAULT,
            page_max_bytes: PAGE_MAX_BYTES_DEFAULT,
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
}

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

    /// The commit that recorded `id`, answered as a replay (`replayed:
    /// true`), or `None` when no commit recorded it.
    fn operation(&self, id: &OperationId) -> Result<Option<Committed>, StoreError>;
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

    #[test]
    fn the_default_bounds_are_the_documented_ones() {
        let bounds = StoreBounds::default();
        assert_eq!(bounds.record_max_bytes, 1_048_576);
        assert_eq!(bounds.unit_max_writes, 256);
        assert_eq!(bounds.list_limit, 1000);
        assert_eq!(bounds.page_max_bytes, 16_777_216);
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
        };
        let text = serde_json::to_string(&witness).expect("encodes");
        assert_eq!(
            text,
            r#"{"store":"store-1","generation":1,"commit":7,"persistence":"durable"}"#
        );
        let back: Witness = serde_json::from_str(&text).expect("decodes");
        assert_eq!(back, witness);
        assert!(back.is_durable());
    }
}
