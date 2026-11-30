//! The context store port (PRD section 5B.6, RKT-RT-7, RKT-CM-9).
//!
//! Truth is append-only logs written in the context store's event schema v1
//! (`docs/design/context-store-and-capture.md` at bw-tools `3f5742997d`):
//! each record keeps `opaque`, `origin` and a payload, so adopting the
//! records into the context store later is a replay, not a migration. The
//! engine is the one writer of its own records; the store owner keeps them
//! durable. On the control store port ([`crate::ports::store`]) the adapter
//! is `hv_engine::context_log::StoreContextLog`: one stream per thread, each
//! append a compare-and-set on the thread's head, which is the single-writer
//! fence ([`StoreError::Conflict`]). Records that must be in the log together
//! or not at all, of one thread or of several, are appended as one unit
//! ([`ContextStorePort::append_unit`]).
//!
//! The port is feature-free, so a record's payload is bounded bytes. The
//! engine encodes each durable `rocket.app/1` event with the body codec
//! under the negotiated bound and appends the bytes; nothing here decodes a
//! body (decision A24).
//!
//! Records that belong to no thread (an operation answer, an instruction
//! edit, an inbox delivery held before the first thread starts) are
//! session-level: their `thread` is [`SESSION_THREAD`], the empty string. A
//! store keeps that key like any other thread, lists it from
//! [`ContextStorePort::threads`] and reads it back, because recovery folds
//! the session-level records too.

use serde::{Deserialize, Serialize};

/// The `thread` of a session-level record: the empty string. It is a
/// contract value of this port, not a missing value; a store must accept,
/// list and read it.
pub const SESSION_THREAD: &str = "";

/// One durable record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreRecord {
    /// The record's place in its thread, assigned by the store on append
    /// and strictly increasing per thread. The engine sends 0. It is the
    /// store's own count: the engine's event cursors are minted separately
    /// and are not the same number.
    pub seq: u64,
    /// The `rocket.app/1` thread id, as text, or [`SESSION_THREAD`] (the
    /// empty string) for a session-level record that belongs to no thread.
    pub thread: String,
    /// Who appended it.
    pub origin: RecordOrigin,
    /// Whether the record stands for an opaque reasoning block. Its payload
    /// then carries the block's size and scope, never the block (PRD
    /// RKT-CM-6).
    pub opaque: bool,
    /// The record's kind word (for example `item_completed`), so the store
    /// can filter without decoding.
    pub kind: String,
    /// The encoded record, at most the negotiated body bound.
    pub payload: Vec<u8>,
    /// `sha256:` and the lowercase hex digest of `payload`, computed by the
    /// engine.
    pub digest: String,
    /// When the engine appended it, as the caller's time.
    pub recorded_at_unix_ms: u64,
}

/// Who appended a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordOrigin {
    /// The turn machinery.
    Engine,
    /// The inbox path (harness model HC-4).
    Inbox,
    /// A recovery that closed what a lost generation left open.
    Recovery,
}

/// One page of a thread's records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadPage {
    /// The records, oldest first.
    pub records: Vec<StoreRecord>,
    /// The `seq` to read after for the next page; `None` at the end.
    pub next: Option<u64>,
}

/// Why the store refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StoreError {
    /// The store cannot commit or read now.
    #[error("store unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
    /// The thread's log ends in a record that was not fully written. A
    /// recovery reads the valid prefix and refuses the torn tail with this
    /// typed error (PRD RKT-RT-7).
    #[error("torn tail after {last_good}")]
    TornTail {
        /// The last record that is whole.
        last_good: u64,
    },
    /// A paged read crossed a write.
    #[error("snapshot changed")]
    SnapshotChanged,
    /// A payload larger than the negotiated bound.
    #[error("payload over bound: {bytes} > {max}")]
    OverBound {
        /// The payload's size.
        bytes: u64,
        /// The bound.
        max: u64,
    },
    /// Another writer appended to the thread's log after this writer last
    /// saw it: the compare-and-set on the log's head missed and nothing was
    /// written. It is the single-writer fence, so a store refuses every
    /// later append of this writer the same way instead of retrying; a
    /// recovery reads the log again.
    #[error("thread {thread:?} moved past {expected:?} (now {current:?}); nothing was written")]
    Conflict {
        /// The thread, or [`SESSION_THREAD`].
        thread: String,
        /// The head the append expected; `None` for an empty log.
        expected: Option<u64>,
        /// The head the store holds when it could say; `None` for an empty
        /// log or a head it could not read.
        current: Option<u64>,
    },
    /// The append may or may not have committed, and looking it up did not
    /// settle it. Never a success: the store settles it before it takes
    /// another append.
    #[error("append outcome unknown: {reason}")]
    Unknown {
        /// Why, for a person.
        reason: String,
    },
}

/// The context store port.
pub trait ContextStorePort {
    /// Append one record; the store assigns its `seq` and returns it. An
    /// append that cannot commit suspends new effects in the engine (PRD
    /// section 5B.20, "Journal cannot commit"). A store with more than one
    /// possible writer fences them by compare-and-set on the thread's head
    /// and answers a lost race [`StoreError::Conflict`]; a store that cannot
    /// state whether an append committed answers [`StoreError::Unknown`].
    fn append(&mut self, record: StoreRecord) -> Result<u64, StoreError>;

    /// Confirm one append by the absolute Unix deadline, in milliseconds.
    /// Success confirms a durable sequence, as for [`Self::append`]. An
    /// adapter with an outstanding write returns [`StoreError::Unknown`]
    /// by the deadline and reconciles that write at its original stream
    /// position before retrying it. The caller keeps the unconfirmed record.
    ///
    /// The default returns `Unknown` immediately without issuing a write.
    fn append_until(
        &mut self,
        _record: StoreRecord,
        _deadline_unix_ms: u64,
    ) -> Result<u64, StoreError> {
        Err(StoreError::Unknown {
            reason: "append_not_confirmed".to_owned(),
        })
    }

    /// Append `records` as one unit that commits all or nothing: every
    /// record, each after the last record of its own thread, or none of
    /// them. The records may belong to more than one thread, and the
    /// records of one thread keep the order they have in `records`. The
    /// store assigns each record's `seq` and returns them in the order
    /// given. The engine appends a turn's opening this way, so a log never
    /// holds part of one.
    ///
    /// A unit holds at least one record. An empty unit is a caller's
    /// mistake, not a state of the store: it is refused
    /// [`StoreError::Unavailable`] with nothing written, and it is never
    /// retried, because the same call can only be refused again. This
    /// error type has no class of its own for a malformed call;
    /// `Unavailable` is its one class for a call that wrote nothing and
    /// lost no race.
    ///
    /// A unit that cannot commit is refused whole, before anything is
    /// written: a store never commits part of a unit and never splits one
    /// into smaller commits. A unit larger than the store takes in one
    /// commit is refused the same way. The control store port bounds a
    /// unit's writes, not its records: at most `store.unit_max_writes`,
    /// one per record and one per other write of the unit, such as the
    /// index document of a thread whose log is new.
    ///
    /// A store that cannot state whether the unit committed answers
    /// [`StoreError::Unknown`] and keeps the question. The same records
    /// handed again are answered from what the first call did and are never
    /// written a second time: their `seq`s when it committed, a refusal
    /// that wrote nothing when it did not.
    fn append_unit(&mut self, records: Vec<StoreRecord>) -> Result<Vec<u64>, StoreError>;

    /// How many records one unit may hold when it appends to exactly
    /// `threads`. A unit of at most that many records, appended to exactly
    /// those threads, is not refused for its size by
    /// [`ContextStorePort::append_unit`]; it may still be refused for any
    /// other reason. The answer is a floor: at least this many fit.
    ///
    /// A store bounds a unit's writes and adds writes of its own: one for
    /// each listed thread whose log does not exist yet. A thread listed
    /// twice counts once. The store answers from what it already holds and
    /// reads nothing, so the call cannot fail: a thread it cannot tell is
    /// new or not counts as new, the worst case.
    ///
    /// Zero means that no record fits a unit on those threads. A caller
    /// that sizes a unit by this answer then adds nothing optional to it:
    /// the engine absorbs no waiting lane message into such an opening.
    /// This method judges no unit. A unit that must hold more than the
    /// store takes, such as a turn's opening whose own records pass the
    /// bound, is handed to `append_unit` and refused there, whole and by
    /// the name of the bound, once for that call; nothing hands it over
    /// again. No bound is judged when a store is built: only the code that
    /// makes a unit knows its size.
    ///
    /// A store with no bound answers [`usize::MAX`], which reads "no
    /// bound": no implementor invents a number.
    fn unit_room(&self, threads: &[&str]) -> usize;

    /// At most `limit` records of `thread` after `after` (from the first
    /// when `None`). `thread` may be [`SESSION_THREAD`]: the session-level
    /// records.
    fn read(&self, thread: &str, after: Option<u64>, limit: u32) -> Result<ReadPage, StoreError>;

    /// The last committed `seq` of `thread`; `None` when it has none.
    fn head(&self, thread: &str) -> Result<Option<u64>, StoreError>;

    /// Every thread with a record, including [`SESSION_THREAD`] when a
    /// session-level record exists.
    fn threads(&self) -> Result<Vec<String>, StoreError>;
}
