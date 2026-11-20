//! `hv.session-list/1`: the one list of the sessions and conversations of an
//! installation's home, the `--json` answer of `hyper session list`
//! (`command.session.list`).
//!
//! The family is a read of the engine PROGRAM, not of one engine: it answers
//! for sessions whose engine is not running, without starting one. So it is
//! not a `rocket.app/1` method and not a member of `hv.session/1`, the reads
//! on one serving session's socket. Its source is Rocket!'s form of 19
//! November 2026 (draft 2, the form integration admitted); Rocket! builds the
//! reader and the command on these types.
//!
//! This module is feature-free: `hyper`, hypervibe-service and Lanes read the
//! document, and the service never enables `conv-rocket-app`. The turn words
//! here are therefore the module's own enums, pinned to the engine's words by
//! `tests/session_list.rs`; the attention's kind is the one
//! [`DecisionKind`] (AR-3).
//!
//! # The documents
//!
//! * [`SessionListRequest`]: what the read is asked with. Every member is
//!   optional and absent when not given, never `null`.
//! * [`SessionListDocument`]: the answer. It names [`SCHEMA_ID`], the time of
//!   the read and one [`SessionListAnswer`], adjacently tagged (`kind`,
//!   `body`): a `page` of rows, `unchanged` with no rows when the caller's
//!   revision still holds, or `denied` with a closed reason, never an empty
//!   list.
//!
//! # Rules the types carry
//!
//! * **Everything is bounded.** Rows by [`ROWS_MAX`]; every string by a byte
//!   bound named in this module; the whole encoded document by
//!   [`DOCUMENT_MAX_BYTES`]. A value over its bound is refused while it is
//!   decoded, never clamped.
//! * **Every word is closed.** A word outside its enum is refused, and so is
//!   a member this version does not define.
//! * **Absent or null, one spelling each.** `thread`, `archived_at_unix_ms`,
//!   `turn`, `last_turn` and `role` are always present and `null` when empty
//!   (the form says `null` for them; the crate's required-nullable
//!   convention). Every other optional member (`title`, `name`, `subject`,
//!   `other_threads`, `commission`, `workspace_root`, `unread`, `next` and
//!   the request's members) is absent when empty, and a present `null` is
//!   refused.
//! * **A row that cannot be read is still a row.** [`SessionListRow::No`]
//!   carries the session, the reason and the journal file's time; nothing
//!   about its threads is stated, so nothing unknown reads as `none` or zero.
//! * **Times are Unix milliseconds.**
//!
//! [`SessionListDocument::decode`] is the reader's entry point: it checks the
//! document bound, decodes with every bound, and then applies
//! [`SessionListDocument::validate`], the rules that span members
//! ([`SessionListRule`]). A plain serde decode checks shape and bounds only.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::index::DecisionKind;
use crate::ident::{
    BoundedVec, ID_MAX_BYTES, LABEL_MAX_BYTES, Limit, NAME_MAX_BYTES, OPAQUE_MAX_BYTES,
    PAGE_MAX_ITEMS, TEXT_MAX_BYTES, Text, Token,
};
use crate::model::wire_enum;
use crate::ports::identity::NativeSessionId;
use crate::ports::work::CommissionId;

pub mod schema;

/// The schema id of the family: the `schema` member of every answer.
pub const SCHEMA_ID: &str = "hv.session-list/1";

/// The most rows of one page, and the largest `limit` a request may name:
/// the shared page bound, 500.
pub const ROWS_MAX: usize = PAGE_MAX_ITEMS;

/// The rows of a page when the request names no `limit`: 50.
pub const LIMIT_DEFAULT: u32 = 50;

/// The length of a session id, in bytes: `rk_` and 26 Crockford base32
/// characters, the registered grammar of [`NativeSessionId`].
pub const SESSION_ID_BYTES: usize = 29;

/// Largest thread id, in bytes: the shared identifier bound, 128.
pub const THREAD_ID_MAX_BYTES: usize = ID_MAX_BYTES;

/// Largest turn id, in bytes: the shared identifier bound, 128.
pub const TURN_ID_MAX_BYTES: usize = ID_MAX_BYTES;

/// Largest thread title, in bytes: the display label bound a thread's title
/// has in `rocket.app/1`, 256.
pub const TITLE_MAX_BYTES: usize = LABEL_MAX_BYTES;

/// Largest custom name, in bytes: the display label bound a thread's custom
/// name has in `rocket.app/1`, 256.
pub const CUSTOM_NAME_MAX_BYTES: usize = LABEL_MAX_BYTES;

/// Largest subject line of an attention, in bytes: one display label, 256.
pub const SUBJECT_MAX_BYTES: usize = LABEL_MAX_BYTES;

/// Largest role word, in bytes: the short name bound a thread's role has in
/// `rocket.app/1`, 64.
pub const ROLE_MAX_BYTES: usize = NAME_MAX_BYTES;

/// Largest workspace root, in bytes: the bound the workspace enrollment
/// record gives a checkout's root, 4,096.
pub const WORKSPACE_ROOT_MAX_BYTES: usize = TEXT_MAX_BYTES;

/// Largest page cursor, in bytes: the shared opaque-token bound, 512.
pub const CURSOR_MAX_BYTES: usize = OPAQUE_MAX_BYTES;

/// Largest revision word, in bytes: 128, room for a prefixed digest.
pub const REVISION_MAX_BYTES: usize = ID_MAX_BYTES;

/// Largest `title_contains` filter, in bytes: no longer than a title, 256.
pub const TITLE_CONTAINS_MAX_BYTES: usize = TITLE_MAX_BYTES;

/// Largest encoded document, in bytes: 8 MiB. [`ROWS_MAX`] rows with every
/// string at its byte bound and every character escaped, every optional
/// member present and every number at its widest encode to less than 5.5 MB;
/// `tests/session_list.rs` builds that page and measures it.
pub const DOCUMENT_MAX_BYTES: usize = 8 * 1024 * 1024;

/// A thread's id: a token of at most [`THREAD_ID_MAX_BYTES`] bytes.
pub type ThreadRef = Token<THREAD_ID_MAX_BYTES>;

/// A turn's id: a token of at most [`TURN_ID_MAX_BYTES`] bytes.
pub type TurnRef = Token<TURN_ID_MAX_BYTES>;

/// A thread's title: a text of at most [`TITLE_MAX_BYTES`] bytes.
pub type Title = Text<TITLE_MAX_BYTES>;

/// A custom name: a text of at most [`CUSTOM_NAME_MAX_BYTES`] bytes.
pub type CustomNameText = Text<CUSTOM_NAME_MAX_BYTES>;

/// The subject line of an attention: a text of at most
/// [`SUBJECT_MAX_BYTES`] bytes, on one line
/// ([`SessionListRule::SubjectNotOneLine`]).
pub type SubjectLine = Text<SUBJECT_MAX_BYTES>;

/// A role word: a token of at most [`ROLE_MAX_BYTES`] bytes.
pub type RoleWord = Token<ROLE_MAX_BYTES>;

/// A workspace root: a text of at most [`WORKSPACE_ROOT_MAX_BYTES`] bytes.
pub type WorkspaceRoot = Text<WORKSPACE_ROOT_MAX_BYTES>;

/// A page cursor: an opaque token of at most [`CURSOR_MAX_BYTES`] bytes. A
/// caller passes it back unchanged and reads nothing from it.
pub type SessionListCursor = Token<CURSOR_MAX_BYTES>;

/// A revision word: an opaque token of at most [`REVISION_MAX_BYTES`] bytes.
/// It changes when any journal file's size or time, or any session's lock,
/// changes.
pub type SessionListRevision = Token<REVISION_MAX_BYTES>;

/// A `title_contains` filter: a text of at most
/// [`TITLE_CONTAINS_MAX_BYTES`] bytes.
pub type TitleFilter = Text<TITLE_CONTAINS_MAX_BYTES>;

/// The `schema` member: always [`SCHEMA_ID`]. Any other word is refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchemaWord;

impl Serialize for SchemaWord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(SCHEMA_ID)
    }
}

impl<'de> Deserialize<'de> for SchemaWord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = Token::<NAME_MAX_BYTES>::deserialize(deserializer)?;
        if word.as_str() == SCHEMA_ID {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(format!(
                "schema `{word}` is not {SCHEMA_ID}"
            )))
        }
    }
}

wire_enum! {
    /// What one row stands for: the request's `rows` word.
    pub enum RowsView {
        /// One row per thread of each session.
        Conversation = "conversation",
        /// One row per session: the thread an attach would open, the
        /// strongest attention over all the session's threads, and a count
        /// of its other threads.
        Session = "session",
    }
}

wire_enum! {
    /// Which sessions a list holds: the request's `group` word.
    pub enum SessionGroup {
        /// Sessions whose attention is not `none`, the oldest waiting first.
        NeedsYou = "needs_you",
        /// Sessions with an open turn and a live engine.
        Working = "working",
        /// Sessions that ended.
        Ended = "ended",
        /// Every session.
        All = "all",
    }
}

wire_enum! {
    /// Whether an engine runs for the session now: its lock is held.
    pub enum Live {
        /// An engine holds the session's lock.
        Yes = "yes",
        /// No engine holds it.
        No = "no",
        /// The lock could not be read.
        Unknown = "unknown",
    }
}

wire_enum! {
    /// Where an open turn is: the words of the engine's turn state that do
    /// not end a turn.
    pub enum OpenTurnState {
        /// Streaming or working.
        Running = "running",
        /// A steer is queued for the next model call.
        Steering = "steering",
        /// Waiting for an approval answer.
        AwaitingApproval = "awaiting_approval",
        /// Waiting for an input answer.
        AwaitingInput = "awaiting_input",
        /// Suspended with retained state.
        Paused = "paused",
    }
}

wire_enum! {
    /// How the last ended turn ended: the words of the engine's execution
    /// axis.
    pub enum TurnEnd {
        /// Ran to its end.
        Completed = "completed",
        /// Failed.
        Failed = "failed",
        /// Cancelled.
        Cancelled = "cancelled",
        /// Interrupted.
        Interrupted = "interrupted",
    }
}

wire_enum! {
    /// Why a session's journal could not be read.
    pub enum UnreadableReason {
        /// The journal is older than this build reads without a writer.
        NeedsMigration = "needs_migration",
        /// The journal is damaged.
        Damaged = "damaged",
        /// The journal changed while it was read.
        ChangedWhileRead = "changed_while_read",
    }
}

wire_enum! {
    /// Why the read was denied.
    pub enum DeniedReason {
        /// The caller is not the person who owns the installation's home.
        NotHomeOwner = "not_home_owner",
        /// The journal folder cannot be read.
        JournalFolderUnreadable = "journal_folder_unreadable",
    }
}

/// What `hyper session list` is asked with. Every member is optional: an
/// absent member takes its default, and a present `null` is refused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionListRequest {
    /// What one row stands for; absent means [`RowsView::Conversation`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub rows: Option<RowsView>,
    /// Which sessions are listed; absent means [`SessionGroup::All`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub group: Option<SessionGroup>,
    /// Only threads with this role word; absent means every role.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub role: Option<RoleWord>,
    /// The `next` of the page before; absent asks for the first page.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub after: Option<SessionListCursor>,
    /// The most rows of the page, 1 to [`ROWS_MAX`]; absent means
    /// [`LIMIT_DEFAULT`]. Zero and anything above the bound are refused,
    /// never clamped.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub limit: Option<Limit<ROWS_MAX>>,
    /// Whether archived threads are listed; absent means no.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub include_archived: Option<bool>,
    /// Only threads whose title contains this text.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub title_contains: Option<TitleFilter>,
    /// The last revision the caller saw. When it still holds, the answer is
    /// `unchanged` with no rows.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub if_revision: Option<SessionListRevision>,
}

impl SessionListRequest {
    /// What one row stands for, with the default applied.
    pub fn view(&self) -> RowsView {
        self.rows.unwrap_or(RowsView::Conversation)
    }

    /// Which sessions are listed, with the default applied.
    pub fn group(&self) -> SessionGroup {
        self.group.unwrap_or(SessionGroup::All)
    }

    /// The most rows of the page, with the default applied.
    pub fn limit(&self) -> u32 {
        self.limit.map_or(LIMIT_DEFAULT, Limit::get)
    }

    /// Whether archived threads are listed, with the default applied.
    pub fn include_archived(&self) -> bool {
        self.include_archived.unwrap_or(false)
    }
}

/// The open turn of a thread.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenTurn {
    /// The turn.
    pub id: TurnRef,
    /// Where it is.
    pub state: OpenTurnState,
}

/// The last ended turn of a thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastTurn {
    /// When it ended, in Unix milliseconds.
    pub ended_at_unix_ms: u64,
    /// How it ended.
    pub end: TurnEnd,
}

/// Whether requests wait for the person, tagged by `state`. `none` is an
/// object with the one member so that a member beside it is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Attention {
    /// No request is open.
    None {},
    /// At least one request is open.
    Open {
        /// The kind of the OLDEST open request.
        kind: DecisionKind,
        /// How many requests are open: at least 1.
        count: u32,
        /// When the oldest was opened, in Unix milliseconds.
        oldest_opened_at_unix_ms: u64,
        /// One short line of the oldest request's subject, where the
        /// request has one.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ident::present"
        )]
        subject: Option<SubjectLine>,
    },
}

impl Attention {
    /// Whether a request is open: the session needs the person.
    pub fn is_open(&self) -> bool {
        matches!(self, Attention::Open { .. })
    }
}

/// A row whose session's journal was read. The members are the same in both
/// views; `other_threads` is present in the per-session view only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadableRow {
    /// The native session id, the stable key.
    pub session: NativeSessionId,
    /// The thread; `null` for a session with no thread yet. In the
    /// per-session view it is the thread an attach would open: the active
    /// thread, else the latest.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub thread: Option<ThreadRef>,
    /// The thread's title (cosmetic), once there is one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub title: Option<Title>,
    /// The custom name, when one was given.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub name: Option<CustomNameText>,
    /// The thread's creation time, in Unix milliseconds; for a row with no
    /// thread, the session record's.
    pub created_at_unix_ms: u64,
    /// The last activity, in Unix milliseconds, derived as the engine's own
    /// thread summary derives it: the latest of the thread's, its turns',
    /// its items' and its requests' times.
    pub last_activity_unix_ms: u64,
    /// When the thread was archived, in Unix milliseconds; `null` when it
    /// is not archived.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub archived_at_unix_ms: Option<u64>,
    /// Whether an engine runs for the session now.
    pub live: Live,
    /// The open turn; `null` when none is open.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub turn: Option<OpenTurn>,
    /// The last ended turn; `null` when none ended.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub last_turn: Option<LastTurn>,
    /// Whether requests wait for the person. In the per-session view it is
    /// the STRONGEST over all the session's threads, so a request waiting in
    /// another thread than the one shown still counts.
    pub attention: Attention,
    /// The thread's role word; `null` for a plain session. A Hyper
    /// conversation is a thread whose role word is `hyper`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub role: Option<RoleWord>,
    /// How many more threads the session has: present on every row of a
    /// per-session page and on no row of a per-conversation page.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub other_threads: Option<u32>,
    /// The session's commission, when it runs under one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub commission: Option<CommissionId>,
    /// The session record's workspace folder, when the record names one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub workspace_root: Option<WorkspaceRoot>,
}

impl ReadableRow {
    /// The rules of one row; `index` is its place in the page.
    fn check(&self, index: usize) -> Result<(), SessionListError> {
        if let Attention::Open { count, subject, .. } = &self.attention {
            if *count == 0 {
                return Err(broken(
                    "answer.body.rows[].attention.count",
                    Some(index),
                    SessionListRule::AttentionCountZero,
                ));
            }
            if let Some(subject) = subject
                && subject.as_str().contains(['\n', '\u{2028}', '\u{2029}'])
            {
                return Err(broken(
                    "answer.body.rows[].attention.subject",
                    Some(index),
                    SessionListRule::SubjectNotOneLine,
                ));
            }
        }
        let thread_state = self.turn.is_some()
            || self.last_turn.is_some()
            || self.attention.is_open()
            || self.other_threads.is_some_and(|others| others > 0);
        if self.thread.is_none() && thread_state {
            return Err(broken(
                "answer.body.rows[].thread",
                Some(index),
                SessionListRule::ThreadlessRowWithThreadState,
            ));
        }
        Ok(())
    }
}

/// A row whose session's journal could not be read. It is still listed,
/// with its session id and its file's time, and never dropped silently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnreadableRow {
    /// The native session id, from the journal file's name.
    pub session: NativeSessionId,
    /// Why the journal could not be read.
    pub reason: UnreadableReason,
    /// The journal file's modification time, in Unix milliseconds.
    pub file_modified_at_unix_ms: u64,
    /// Whether an engine runs for the session now.
    pub live: Live,
}

/// One row of a page, tagged by `readable`: `yes` with the row's members,
/// or `no` with the reason.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "readable", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionListRow {
    /// The session's journal was read.
    Yes(ReadableRow),
    /// The session's journal could not be read.
    No(UnreadableRow),
}

impl SessionListRow {
    /// The row's session.
    pub fn session(&self) -> &NativeSessionId {
        match self {
            SessionListRow::Yes(row) => &row.session,
            SessionListRow::No(row) => &row.session,
        }
    }
}

/// How many sessions the home holds, by group: over ALL its sessions, not
/// over the page. When the page says `complete: false`, every count is a
/// lower bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCounts {
    /// Sessions whose attention is not `none`.
    pub needs_you: u32,
    /// Sessions with an open turn and a live engine.
    pub working: u32,
    /// Sessions that ended.
    pub ended: u32,
    /// Every session.
    pub total: u32,
}

/// A page of rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionListPage {
    /// The revision the page was read at.
    pub revision: SessionListRevision,
    /// `true` only when every session of the home was read.
    pub complete: bool,
    /// How many sessions were not read: present, and at least 1, exactly
    /// when `complete` is `false`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub unread: Option<u32>,
    /// The counts over all sessions of the home.
    pub counts: SessionCounts,
    /// The rows, at most [`ROWS_MAX`].
    pub rows: BoundedVec<SessionListRow, ROWS_MAX>,
    /// The cursor of the next page; absent on the last page.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub next: Option<SessionListCursor>,
}

impl SessionListPage {
    /// Refuse a page that breaks a rule of the family
    /// ([`SessionListRule`]). The bounds are the types' own: a decoded or
    /// constructed value already holds them.
    pub fn validate(&self) -> Result<(), SessionListError> {
        match (self.complete, self.unread) {
            (true, Some(_)) => {
                return Err(broken(
                    "answer.body.unread",
                    None,
                    SessionListRule::UnreadOnComplete,
                ));
            }
            (false, None | Some(0)) => {
                return Err(broken(
                    "answer.body.unread",
                    None,
                    SessionListRule::IncompleteWithoutUnread,
                ));
            }
            _ => {}
        }
        if self.rows.is_empty() && self.next.is_some() {
            return Err(broken(
                "answer.body.next",
                None,
                SessionListRule::NextOnEmptyPage,
            ));
        }
        let per_session = self
            .rows
            .iter()
            .any(|row| matches!(row, SessionListRow::Yes(row) if row.other_threads.is_some()));
        let mut keys: BTreeSet<(&str, Option<&str>)> = BTreeSet::new();
        let mut read: BTreeSet<&str> = BTreeSet::new();
        let mut unreadable: BTreeSet<&str> = BTreeSet::new();
        let mut needing: BTreeSet<&str> = BTreeSet::new();
        for (index, row) in self.rows.iter().enumerate() {
            match row {
                SessionListRow::Yes(row) => {
                    row.check(index)?;
                    if row.other_threads.is_some() != per_session {
                        return Err(broken(
                            "answer.body.rows[].other_threads",
                            Some(index),
                            SessionListRule::MixedViews,
                        ));
                    }
                    let session = row.session.as_str();
                    let thread = if per_session {
                        None
                    } else {
                        row.thread.as_ref().map(|thread| thread.as_str())
                    };
                    if unreadable.contains(session) || !keys.insert((session, thread)) {
                        return Err(broken(
                            "answer.body.rows[]",
                            Some(index),
                            SessionListRule::DuplicateRow,
                        ));
                    }
                    read.insert(session);
                    if row.attention.is_open() {
                        needing.insert(session);
                    }
                }
                SessionListRow::No(row) => {
                    if self.complete {
                        return Err(broken(
                            "answer.body.complete",
                            Some(index),
                            SessionListRule::UnreadableRowOnComplete,
                        ));
                    }
                    let session = row.session.as_str();
                    if read.contains(session) || !unreadable.insert(session) {
                        return Err(broken(
                            "answer.body.rows[]",
                            Some(index),
                            SessionListRule::DuplicateRow,
                        ));
                    }
                }
            }
        }
        if let Some(unread) = self.unread
            && u64::from(unread) < count(unreadable.len())
        {
            return Err(broken(
                "answer.body.unread",
                None,
                SessionListRule::UnreadBelowUnreadableRows,
            ));
        }
        let counts = self.counts;
        for (member, value) in [
            ("answer.body.counts.needs_you", counts.needs_you),
            ("answer.body.counts.working", counts.working),
            ("answer.body.counts.ended", counts.ended),
        ] {
            if value > counts.total {
                return Err(broken(member, None, SessionListRule::CountAboveTotal));
            }
        }
        if u64::from(counts.total) < count(read.len()) {
            return Err(broken(
                "answer.body.counts.total",
                None,
                SessionListRule::CountBelowPage,
            ));
        }
        if u64::from(counts.needs_you) < count(needing.len()) {
            return Err(broken(
                "answer.body.counts.needs_you",
                None,
                SessionListRule::CountBelowPage,
            ));
        }
        Ok(())
    }
}

/// The `unchanged` answer: the caller's revision still holds. No rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionListUnchanged {
    /// The revision that still holds.
    pub revision: SessionListRevision,
}

/// The `denied` answer: the read was refused. No rows, and never an empty
/// list in its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionListDenied {
    /// Why.
    pub reason: DeniedReason,
}

/// What the read answered, adjacently tagged (`kind`, `body`).
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum SessionListAnswer {
    /// A page of rows.
    Page(SessionListPage),
    /// The caller's revision still holds.
    Unchanged(SessionListUnchanged),
    /// The read was refused.
    Denied(SessionListDenied),
}

/// One answer of `hyper session list --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionListDocument {
    /// [`SCHEMA_ID`].
    pub schema: SchemaWord,
    /// When the home was read, in Unix milliseconds.
    pub observed_at_unix_ms: u64,
    /// The answer.
    pub answer: SessionListAnswer,
}

impl SessionListDocument {
    /// A document holding `answer`, read at `observed_at_unix_ms`.
    pub fn new(observed_at_unix_ms: u64, answer: SessionListAnswer) -> Self {
        Self {
            schema: SchemaWord,
            observed_at_unix_ms,
            answer,
        }
    }

    /// Refuse a document that breaks a rule of the family: a page's rules
    /// are [`SessionListPage::validate`]; `unchanged` and `denied` have
    /// none beyond their types.
    pub fn validate(&self) -> Result<(), SessionListError> {
        match &self.answer {
            SessionListAnswer::Page(page) => page.validate(),
            SessionListAnswer::Unchanged(_) | SessionListAnswer::Denied(_) => Ok(()),
        }
    }

    /// Decode one document. More than [`DOCUMENT_MAX_BYTES`] bytes are
    /// refused before anything is parsed; then every member, word and bound
    /// is checked while decoding; then [`SessionListDocument::validate`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SessionListError> {
        if bytes.len() > DOCUMENT_MAX_BYTES {
            return Err(SessionListError::TooLarge {
                max: DOCUMENT_MAX_BYTES,
                len: bytes.len(),
            });
        }
        let document: Self =
            serde_json::from_slice(bytes).map_err(|error| SessionListError::Decode {
                line: error.line(),
                column: error.column(),
                message: error.to_string(),
            })?;
        document.validate()?;
        Ok(document)
    }

    /// Encode the document, compact, with members in declaration order. A
    /// document that breaks a rule, or that encodes to more than
    /// [`DOCUMENT_MAX_BYTES`] bytes, is refused.
    pub fn encode(&self) -> Result<Vec<u8>, SessionListError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|error| SessionListError::Encode {
            message: error.to_string(),
        })?;
        if bytes.len() > DOCUMENT_MAX_BYTES {
            return Err(SessionListError::TooLarge {
                max: DOCUMENT_MAX_BYTES,
                len: bytes.len(),
            });
        }
        Ok(bytes)
    }
}

wire_enum! {
    /// A rule of the family that spans members: what
    /// [`SessionListPage::validate`] refuses.
    pub enum SessionListRule {
        /// `complete: false` without `unread`, or with `unread: 0`.
        IncompleteWithoutUnread = "incomplete_without_unread",
        /// `unread` beside `complete: true`.
        UnreadOnComplete = "unread_on_complete",
        /// A row that is not readable beside `complete: true`: a session
        /// whose journal could not be read was not read.
        UnreadableRowOnComplete = "unreadable_row_on_complete",
        /// `unread` is less than the page's rows that are not readable.
        UnreadBelowUnreadableRows = "unread_below_unreadable_rows",
        /// `needs_you`, `working` or `ended` is above `total`.
        CountAboveTotal = "count_above_total",
        /// A count is below what the page itself shows: `total` below the
        /// page's read sessions, or `needs_you` below the page's sessions
        /// whose attention is open. The counts are over all sessions.
        CountBelowPage = "count_below_page",
        /// `next` on a page with no rows.
        NextOnEmptyPage = "next_on_empty_page",
        /// An open attention that counts no request.
        AttentionCountZero = "attention_count_zero",
        /// A subject of more than one line.
        SubjectNotOneLine = "subject_not_one_line",
        /// `other_threads` on some readable rows of a page and not on
        /// others: a page holds one view.
        MixedViews = "mixed_views",
        /// A row with no thread that states a turn, a last turn, an open
        /// attention or other threads.
        ThreadlessRowWithThreadState = "threadless_row_with_thread_state",
        /// The same row twice: a session and thread in a per-conversation
        /// page, a session in a per-session page, or a session that is
        /// listed as not readable and listed again.
        DuplicateRow = "duplicate_row",
    }
}

/// Why a document was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionListError {
    /// Longer than [`DOCUMENT_MAX_BYTES`]; checked before anything else.
    #[error("session list: {len} bytes exceed the {max}-byte document bound")]
    TooLarge {
        /// The bound.
        max: usize,
        /// The refused length.
        len: usize,
    },
    /// Not a document of this version: not JSON, a member or a word this
    /// version does not define, a missing member, or a value outside its
    /// bound. The message is the decoder's and names the member or the
    /// value.
    #[error("session list: {message}")]
    Decode {
        /// Line of the refusal, from 1.
        line: usize,
        /// Column of the refusal, in bytes.
        column: usize,
        /// The decoder's message.
        message: String,
    },
    /// The document did not encode.
    #[error("session list: the document does not encode: {message}")]
    Encode {
        /// The encoder's message.
        message: String,
    },
    /// The document breaks a rule that spans members.
    #[error("session list: {member}: {rule}")]
    Rule {
        /// The member that breaks the rule, as a path from the document.
        member: &'static str,
        /// The row's place in the page, for a rule about a row.
        row: Option<usize>,
        /// The rule.
        rule: SessionListRule,
    },
}

fn broken(member: &'static str, row: Option<usize>, rule: SessionListRule) -> SessionListError {
    SessionListError::Rule { member, row, rule }
}

fn count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}
