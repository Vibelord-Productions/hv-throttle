//! The wire of the owner-socket feed transport, `hv.graph.feed/1`: the
//! messages, the handshake, the server's sans-IO session and the client's
//! answer checks, with no I/O.
//!
//! An owner serves its store's [`FactFeed`] on a local socket under
//! `$HYPER_HOME/run/` whose name starts with the owner's prefix (Reactor's is
//! [`REACTOR_FACTS_SOCKET`]); [`socket_path`] resolves that name for both
//! ends. The projector reads it as a [`FactFeed`]. The socket, the admission
//! by peer credentials and the deadline are the two ends' code
//! (`hv-node-runtime::feed_socket` serves,
//! `hv-capabilities::graph::owner_socket` reads); this module is everything
//! both ends must agree on.
//!
//! **Framing.** The one-bus NDJSON codec of A43, [`crate::wire`], with the
//! frame bound [`FEED_FRAME_BOUND`] (the codec's 1 MiB ceiling). A codec
//! refusal leaves the stream out of sync: the reader answers one `refused`
//! line ([`RefusedCode::FrameTooLarge`] or [`RefusedCode::Malformed`]) and
//! closes. The message schema (the `type` member and each message's fields)
//! is this protocol's own, checked after the codec: a line it refuses is
//! [`RefusedCode::InvalidMessage`]. The protocol's own vectors are
//! `docs/contracts/wire/hv.graph.feed-1.vectors.json`.
//!
//! **Handshake.** The local-socket convention's: the client's first line is
//! `hello{protocol, versions}`, answered by `ready{protocol, version}` (the
//! highest revision both sides offer) or `refused{code, detail}`. A server
//! that refuses a peer's credentials sends one `refused` line with
//! [`RefusedCode::PeerNotAdmitted`] before it reads any byte, and closes.
//!
//! **Requests and answers.** After `ready`, the client sends one request at
//! a time and reads its answer; `seq` pairs them.
//!
//! | Request | Answer |
//! |---|---|
//! | `read{seq, after, limit}` | `tail_page{seq, page}`: an [`OutboxPage`] |
//! | `snapshot{seq, after, limit}` | `snapshot_page{seq, page}`: a [`SnapshotPage`] |
//! | `cursor_order{seq, a, b}` | `cursor_order{seq, order}`: `less`, `equal`, `greater` or `null` |
//! | any | `error{seq, error}`: a [`WireFeedError`], the typed [`FeedError`] |
//!
//! A request's `limit` reaches the owner's feed unchanged, so a limit out of
//! range answers [`FeedError::InvalidLimit`]. A page is never cut to fit a
//! frame: when the encoded page would pass the server's answer bound, the
//! server reads again with half the facts ([`ServerSession`]), which the feed
//! contract allows (a page holds at most `limit` facts). The re-read names
//! the same `after`: a tail re-read starts at the same cursor, and a
//! snapshot re-read continues the same held read point from the same
//! snapshot cursor, so no new snapshot opens mid-sequence. Only the first
//! page of a snapshot (`after` is `null`) is re-read by starting the
//! snapshot again; the client never saw the first read point, so it still
//! sees exactly one. A single fact always fits the 1 MiB bound: its body is
//! at most [`GRAPH_FACT_MAX_BYTES`].
//!
//! The client checks every answer against its request before it hands a
//! page on ([`decode_answer`]): the `seq`, the answer's kind, and the page's
//! own consistency ([`check_tail`], [`SnapshotPage::check`]). A connection
//! that fails at any point yields no page; the reader reports the feed
//! unavailable and reconnects.
//!
//! [`GRAPH_FACT_MAX_BYTES`]: crate::graph::fact::GRAPH_FACT_MAX_BYTES

use core::cmp::Ordering;
use core::fmt;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{FactFeed, FeedError, SnapshotCursor, SnapshotPage, check_tail};
use crate::ident::{BoundedVec, ShortText};
use crate::ports::store::{OutboxCursor, OutboxPage};
use crate::wire::{self as codec, DecodeError, EncodeError, FrameBound, Refusal};

/// The protocol's name, as `hello` and `ready` carry it.
pub const PROTOCOL: &str = "hv.graph.feed/1";

/// The revisions of [`PROTOCOL`] this crate speaks, oldest first.
pub const REVISIONS: &[u32] = &[1];

/// The most revisions a `hello` may offer.
pub const VERSIONS_MAX: usize = 16;

/// The protocol's frame bound: the A43 codec's ceiling, 1 MiB before the
/// LF. Both ends read lines within it. A server may answer within a
/// smaller bound ([`ServerSession::with_answer_bound`]); a page of fact
/// bodies larger than its bound is served in smaller pages.
pub const FEED_FRAME_BOUND: FrameBound = FrameBound::CEILING;

/// The feed setting's transport kind that names this transport.
pub const OWNER_SOCKET_KIND: &str = "owner_socket";

/// The directory under `$HYPER_HOME` that holds every owner socket.
pub const SOCKET_DIR: &str = "run";

/// Reactor's fact-feed socket, relative to `$HYPER_HOME`.
pub const REACTOR_FACTS_SOCKET: &str = "run/reactor-facts.sock";

/// Why a socket name was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the owner socket path {path:?} is not a relative path under {SOCKET_DIR}/ made of normal segments (no empty segment, `.` or `..`)"
)]
pub struct SocketPathError {
    /// The refused name.
    pub path: String,
}

/// Resolve an owner socket's name, relative to `$HYPER_HOME`, the one way
/// the server binds it and the projector connects to it: `home` joined with
/// `relative`. The name is checked as a string before any path is built:
/// split on `/`, its first segment is [`SOCKET_DIR`], at least one segment
/// follows, and every segment is normal. An empty segment (a leading,
/// trailing or repeated `/`, so also an absolute name), `.` and `..` are
/// refused.
pub fn socket_path(home: &Path, relative: &str) -> Result<PathBuf, SocketPathError> {
    let refused = || SocketPathError {
        path: relative.to_owned(),
    };
    let mut segments = relative.split('/');
    if segments.next() != Some(SOCKET_DIR) {
        return Err(refused());
    }
    let mut rest = 0usize;
    for segment in segments {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(refused());
        }
        rest += 1;
    }
    if rest == 0 {
        return Err(refused());
    }
    Ok(home.join(relative))
}

// ------------------------------------------------------------ messages

/// Why one side refused the other. It is the last line that side sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusedCode {
    /// The hello named another protocol.
    UnsupportedProtocol,
    /// No revision is offered by both sides.
    NoCommonVersion,
    /// The server's admission refused the peer's credentials.
    PeerNotAdmitted,
    /// A line passed the frame bound.
    FrameTooLarge,
    /// A line is not one JSON object in UTF-8, or nests too deep.
    Malformed,
    /// A line is a JSON object but not a valid message.
    InvalidMessage,
    /// A valid message that the protocol's state does not allow.
    ProtocolViolation,
}

impl RefusedCode {
    /// The wire word.
    pub const fn as_str(self) -> &'static str {
        match self {
            RefusedCode::UnsupportedProtocol => "unsupported_protocol",
            RefusedCode::NoCommonVersion => "no_common_version",
            RefusedCode::PeerNotAdmitted => "peer_not_admitted",
            RefusedCode::FrameTooLarge => "frame_too_large",
            RefusedCode::Malformed => "malformed",
            RefusedCode::InvalidMessage => "invalid_message",
            RefusedCode::ProtocolViolation => "protocol_violation",
        }
    }
}

impl fmt::Display for RefusedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A line the client sends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    /// The first line: the protocol and the revisions the client speaks.
    Hello {
        /// [`PROTOCOL`].
        protocol: ShortText,
        /// The revisions offered.
        versions: BoundedVec<u32, VERSIONS_MAX>,
    },
    /// [`FactFeed::read`].
    Read {
        /// The request's number on this connection.
        seq: u64,
        /// The cursor to read after; `null` from the retained floor.
        #[serde(deserialize_with = "crate::ident::nullable")]
        after: Option<OutboxCursor>,
        /// The page limit, passed to the feed unchanged.
        limit: u32,
    },
    /// [`FactFeed::snapshot`].
    Snapshot {
        /// The request's number on this connection.
        seq: u64,
        /// The snapshot position to continue after; `null` to start one.
        #[serde(deserialize_with = "crate::ident::nullable")]
        after: Option<SnapshotCursor>,
        /// The page limit, passed to the feed unchanged.
        limit: u32,
    },
    /// [`FactFeed::cursor_order`].
    CursorOrder {
        /// The request's number on this connection.
        seq: u64,
        /// The first cursor.
        a: OutboxCursor,
        /// The second cursor.
        b: OutboxCursor,
    },
}

/// The owner's order of two cursors on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireOrdering {
    /// `a` was committed before `b`.
    Less,
    /// One position.
    Equal,
    /// `a` was committed after `b`.
    Greater,
}

impl From<Ordering> for WireOrdering {
    fn from(order: Ordering) -> Self {
        match order {
            Ordering::Less => WireOrdering::Less,
            Ordering::Equal => WireOrdering::Equal,
            Ordering::Greater => WireOrdering::Greater,
        }
    }
}

impl From<WireOrdering> for Ordering {
    fn from(order: WireOrdering) -> Self {
        match order {
            WireOrdering::Less => Ordering::Less,
            WireOrdering::Equal => Ordering::Equal,
            WireOrdering::Greater => Ordering::Greater,
        }
    }
}

/// [`FeedError`] on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireFeedError {
    /// [`FeedError::InvalidLimit`].
    InvalidLimit {
        /// The refused limit.
        limit: u32,
    },
    /// [`FeedError::Unavailable`].
    Unavailable {
        /// Why, for a person.
        reason: ShortText,
    },
    /// [`FeedError::NotAuthorized`].
    NotAuthorized,
    /// [`FeedError::SnapshotRestart`].
    SnapshotRestart,
    /// [`FeedError::Inconsistent`].
    Inconsistent {
        /// What is wrong, for a person.
        reason: ShortText,
    },
}

/// The reason a client gives an inconsistency its owner reported: the
/// owner's own words are on the wire, and [`FeedError::Inconsistent`] holds
/// a static reason.
pub const OWNER_INCONSISTENT: &str = "the owner's feed reported an inconsistent page";

impl From<&FeedError> for WireFeedError {
    fn from(error: &FeedError) -> Self {
        match error {
            FeedError::InvalidLimit { limit } => WireFeedError::InvalidLimit { limit: *limit },
            FeedError::Unavailable { reason } => WireFeedError::Unavailable {
                reason: reason.clone(),
            },
            FeedError::NotAuthorized => WireFeedError::NotAuthorized,
            FeedError::SnapshotRestart => WireFeedError::SnapshotRestart,
            FeedError::Inconsistent { reason } => WireFeedError::Inconsistent {
                reason: short_text(reason),
            },
        }
    }
}

impl From<WireFeedError> for FeedError {
    fn from(error: WireFeedError) -> Self {
        match error {
            WireFeedError::InvalidLimit { limit } => FeedError::InvalidLimit { limit },
            WireFeedError::Unavailable { reason } => FeedError::Unavailable { reason },
            WireFeedError::NotAuthorized => FeedError::NotAuthorized,
            WireFeedError::SnapshotRestart => FeedError::SnapshotRestart,
            WireFeedError::Inconsistent { .. } => FeedError::Inconsistent {
                reason: OWNER_INCONSISTENT,
            },
        }
    }
}

/// A line the server sends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServerMessage {
    /// The answer to an accepted hello.
    Ready {
        /// [`PROTOCOL`].
        protocol: ShortText,
        /// The revision the connection speaks.
        version: u32,
    },
    /// The last line before the server closes.
    Refused {
        /// Why.
        code: RefusedCode,
        /// Why, for a person. Never a credential or a fact.
        detail: ShortText,
    },
    /// The answer to `read`.
    TailPage {
        /// The request's `seq`.
        seq: u64,
        /// The page.
        page: OutboxPage,
    },
    /// The answer to `snapshot`.
    SnapshotPage {
        /// The request's `seq`.
        seq: u64,
        /// The page.
        page: SnapshotPage,
    },
    /// The answer to `cursor_order`.
    CursorOrder {
        /// The request's `seq`.
        seq: u64,
        /// The order; `null` when the owner cannot compare the two.
        #[serde(deserialize_with = "crate::ident::nullable")]
        order: Option<WireOrdering>,
    },
    /// The feed's typed error for one request; the connection stays open.
    Error {
        /// The request's `seq`.
        seq: u64,
        /// The error.
        error: WireFeedError,
    },
}

/// The `refused` code a reader answers a codec refusal with: the shared
/// codec's line and JSON refusals are `frame_too_large` or `malformed`.
pub const fn refused_code(refusal: Refusal) -> RefusedCode {
    match refusal {
        Refusal::FrameTooLarge => RefusedCode::FrameTooLarge,
        _ => RefusedCode::Malformed,
    }
}

/// The `refused` code a reader answers a decode failure with. A line the
/// codec accepts but this protocol's schema refuses (a missing or unknown
/// `type`, an unknown member, a value of the wrong shape) is
/// `invalid_message`: the feed's message schema is checked after the
/// shared codec, never by it.
pub const fn decode_refused_code(error: &DecodeError) -> RefusedCode {
    match error {
        DecodeError::Refused(refusal) => refused_code(*refusal),
        DecodeError::Invalid(_) => RefusedCode::InvalidMessage,
    }
}

/// Decode one line (without its LF) of this protocol.
pub fn decode<T: DeserializeOwned>(line: &[u8]) -> Result<T, DecodeError> {
    codec::decode(line, FEED_FRAME_BOUND)
}

/// Encode one message of this protocol as a line, LF included, within
/// `bound`.
pub fn encode<T: Serialize>(message: &T, bound: FrameBound) -> Result<Vec<u8>, EncodeError> {
    codec::encode(message, bound)
}

/// `text` as a [`ShortText`], cut at the bound on a character boundary and
/// with control characters replaced, so a diagnostic always fits.
pub fn short_text(text: &str) -> ShortText {
    let mut out = String::with_capacity(text.len().min(crate::ident::TEXT_MAX_BYTES));
    for c in text.chars() {
        let c = if crate::ident::is_text_char(c) {
            c
        } else {
            ' '
        };
        if out.len() + c.len_utf8() > crate::ident::TEXT_MAX_BYTES {
            break;
        }
        out.push(c);
    }
    if out.is_empty() {
        out.push('-');
    }
    match ShortText::new(&out) {
        Ok(text) => text,
        Err(error) => unreachable!("a bounded text of text characters is a short text: {error}"),
    }
}

/// The highest revision both `offered` and [`REVISIONS`] hold.
pub fn negotiate(offered: &[u32]) -> Option<u32> {
    offered
        .iter()
        .copied()
        .filter(|version| REVISIONS.contains(version))
        .max()
}

// ------------------------------------------------------------ server side

/// What the server sends after one line, and whether it then closes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The line to send, LF included.
    pub line: Vec<u8>,
    /// Whether the connection ends after it.
    pub close: bool,
}

/// The server's protocol state for one connection: the handshake, then one
/// answer per request, read from the owner's feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerSession {
    version: Option<u32>,
    answer_bound: FrameBound,
}

impl Default for ServerSession {
    fn default() -> Self {
        ServerSession::new()
    }
}

impl ServerSession {
    /// A connection that has not said hello, answering within
    /// [`FEED_FRAME_BOUND`].
    pub fn new() -> ServerSession {
        ServerSession::with_answer_bound(FEED_FRAME_BOUND)
    }

    /// A connection whose pages are answered within `bound`, at most
    /// [`FEED_FRAME_BOUND`]: a server may keep its frames smaller than the
    /// protocol's bound, never larger.
    pub fn with_answer_bound(bound: FrameBound) -> ServerSession {
        ServerSession {
            version: None,
            answer_bound: bound.min(FEED_FRAME_BOUND),
        }
    }

    /// The negotiated revision, after `ready`.
    pub fn version(&self) -> Option<u32> {
        self.version
    }

    /// The `refused` line for `code`, after which the server closes.
    pub fn refuse(code: RefusedCode, detail: &str) -> Reply {
        let message = ServerMessage::Refused {
            code,
            detail: short_text(detail),
        };
        let line = match encode(&message, FEED_FRAME_BOUND) {
            Ok(line) => line,
            Err(error) => unreachable!("a refusal of a short text fits the frame: {error}"),
        };
        Reply { line, close: true }
    }

    /// Answer one line the decoder produced: a framing fault, the hello or
    /// a request. A request reads `feed`.
    pub fn on_line(&mut self, line: Result<Vec<u8>, Refusal>, feed: &dyn FactFeed) -> Reply {
        let line = match line {
            Ok(line) => line,
            Err(refusal) => {
                return Self::refuse(refused_code(refusal), &format!("the line: {refusal}"));
            }
        };
        let message: ClientMessage = match decode(&line) {
            Ok(message) => message,
            Err(error) => return Self::refuse(decode_refused_code(&error), &error.to_string()),
        };
        match (self.version, message) {
            (None, ClientMessage::Hello { protocol, versions }) => {
                if protocol.as_str() != PROTOCOL {
                    return Self::refuse(
                        RefusedCode::UnsupportedProtocol,
                        &format!("this socket speaks {PROTOCOL}, not {protocol}"),
                    );
                }
                let Some(version) = negotiate(&versions) else {
                    return Self::refuse(
                        RefusedCode::NoCommonVersion,
                        &format!(
                            "this socket speaks revisions {REVISIONS:?} of {PROTOCOL}; the hello offered {:?}",
                            versions.as_slice()
                        ),
                    );
                };
                self.version = Some(version);
                answer(&ServerMessage::Ready {
                    protocol: short_text(PROTOCOL),
                    version,
                })
            }
            (Some(_), ClientMessage::Hello { .. }) => Self::refuse(
                RefusedCode::ProtocolViolation,
                "a second hello on one connection",
            ),
            (None, _) => Self::refuse(RefusedCode::ProtocolViolation, "a request before the hello"),
            (Some(_), ClientMessage::Read { seq, after, limit }) => {
                answer_tail(feed, self.answer_bound, seq, after.as_ref(), limit)
            }
            (Some(_), ClientMessage::Snapshot { seq, after, limit }) => {
                answer_snapshot(feed, self.answer_bound, seq, after.as_ref(), limit)
            }
            (Some(_), ClientMessage::CursorOrder { seq, a, b }) => {
                answer(&ServerMessage::CursorOrder {
                    seq,
                    order: feed.cursor_order(&a, &b).map(WireOrdering::from),
                })
            }
        }
    }
}

/// A small answer: a ready, an order or an error, which always fits.
fn answer(message: &ServerMessage) -> Reply {
    match encode(message, FEED_FRAME_BOUND) {
        Ok(line) => Reply { line, close: false },
        Err(error) => ServerSession::refuse(RefusedCode::FrameTooLarge, &error.to_string()),
    }
}

fn answer_error(seq: u64, error: &FeedError) -> Reply {
    answer(&ServerMessage::Error {
        seq,
        error: WireFeedError::from(error),
    })
}

fn single_fact_too_large(seq: u64) -> Reply {
    answer_error(
        seq,
        &FeedError::Unavailable {
            reason: short_text("one fact does not fit the server's frame bound"),
        },
    )
}

fn over_limit(seq: u64) -> Reply {
    answer_error(
        seq,
        &FeedError::Inconsistent {
            reason: "the page holds more facts than the limit",
        },
    )
}

/// Whether `facts` facts pass `limit`.
fn passes(facts: usize, limit: u32) -> bool {
    u64::try_from(facts).unwrap_or(u64::MAX) > u64::from(limit)
}

/// The smaller limit for a page of `facts` facts that did not fit: half.
fn halve(facts: usize) -> u32 {
    u32::try_from(facts / 2).unwrap_or(u32::MAX).max(1)
}

fn answer_tail(
    feed: &dyn FactFeed,
    bound: FrameBound,
    seq: u64,
    after: Option<&OutboxCursor>,
    limit: u32,
) -> Reply {
    let mut limit = limit;
    // Each pass reads at most half the facts of the last, so this ends.
    loop {
        let page = match feed.read(after, limit) {
            Ok(page) => page,
            Err(error) => return answer_error(seq, &error),
        };
        let facts = page.facts.len();
        if passes(facts, limit) {
            return over_limit(seq);
        }
        match encode(&ServerMessage::TailPage { seq, page }, bound) {
            Ok(line) => return Reply { line, close: false },
            Err(EncodeError::FrameTooLarge) if facts > 1 => limit = halve(facts),
            Err(_) => return single_fact_too_large(seq),
        }
    }
}

fn answer_snapshot(
    feed: &dyn FactFeed,
    bound: FrameBound,
    seq: u64,
    after: Option<&SnapshotCursor>,
    limit: u32,
) -> Reply {
    let mut limit = limit;
    // Each pass reads at most half the facts of the last, so this ends.
    loop {
        let page = match feed.snapshot(after, limit) {
            Ok(page) => page,
            Err(error) => return answer_error(seq, &error),
        };
        let facts = page.facts.len();
        if passes(facts, limit) {
            return over_limit(seq);
        }
        match encode(&ServerMessage::SnapshotPage { seq, page }, bound) {
            Ok(line) => return Reply { line, close: false },
            Err(EncodeError::FrameTooLarge) if facts > 1 => limit = halve(facts),
            Err(_) => return single_fact_too_large(seq),
        }
    }
}

// ------------------------------------------------------------ client side

/// The client's `hello` line.
pub fn hello_line() -> Vec<u8> {
    let versions = match BoundedVec::new(REVISIONS.to_vec()) {
        Ok(versions) => versions,
        Err(error) => unreachable!("the revisions fit the bound: {error}"),
    };
    let message = ClientMessage::Hello {
        protocol: short_text(PROTOCOL),
        versions,
    };
    match encode(&message, FEED_FRAME_BOUND) {
        Ok(line) => line,
        Err(error) => unreachable!("a hello fits the frame: {error}"),
    }
}

/// Why a client's exchange failed. Every one ends the connection; the
/// reader reports the feed unavailable (or not authorized) and holds no
/// page from it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    /// The server's line was not a valid message.
    #[error("{PROTOCOL}: {0}")]
    Wire(#[from] DecodeError),
    /// The server refused the client.
    #[error("{PROTOCOL} refused: {code}: {detail}")]
    Refused {
        /// Why.
        code: RefusedCode,
        /// Why, for a person.
        detail: String,
    },
    /// A valid message that does not answer what was asked.
    #[error("{PROTOCOL}: {0}")]
    Unexpected(&'static str),
}

impl ClientError {
    /// The [`FeedError`] a reader reports for this failure: a refused peer
    /// is [`FeedError::NotAuthorized`]; anything else leaves the feed
    /// [`FeedError::Unavailable`].
    pub fn feed_error(&self) -> FeedError {
        match self {
            ClientError::Refused {
                code: RefusedCode::PeerNotAdmitted,
                ..
            } => FeedError::NotAuthorized,
            other => FeedError::Unavailable {
                reason: short_text(&other.to_string()),
            },
        }
    }
}

/// Read the server's answer to the hello: the negotiated revision, which
/// must be one the client offered.
pub fn accept_handshake(line: &[u8]) -> Result<u32, ClientError> {
    match decode::<ServerMessage>(line)? {
        ServerMessage::Ready { protocol, version } => {
            if protocol.as_str() != PROTOCOL {
                return Err(ClientError::Unexpected("ready names another protocol"));
            }
            if !REVISIONS.contains(&version) {
                return Err(ClientError::Unexpected(
                    "ready names a revision the client did not offer",
                ));
            }
            Ok(version)
        }
        ServerMessage::Refused { code, detail } => Err(ClientError::Refused {
            code,
            detail: detail.into_string(),
        }),
        _ => Err(ClientError::Unexpected("the answer to hello is not ready")),
    }
}

/// One [`FactFeed`] call as a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// [`FactFeed::read`].
    Read {
        /// The cursor to read after.
        after: Option<OutboxCursor>,
        /// The limit.
        limit: u32,
    },
    /// [`FactFeed::snapshot`].
    Snapshot {
        /// The snapshot position to continue after.
        after: Option<SnapshotCursor>,
        /// The limit.
        limit: u32,
    },
    /// [`FactFeed::cursor_order`].
    CursorOrder {
        /// The first cursor.
        a: OutboxCursor,
        /// The second cursor.
        b: OutboxCursor,
    },
}

impl Request {
    /// The request's line, numbered `seq`. Every request fits the frame:
    /// its cursors are bounded.
    pub fn line(&self, seq: u64) -> Vec<u8> {
        let message = match self.clone() {
            Request::Read { after, limit } => ClientMessage::Read { seq, after, limit },
            Request::Snapshot { after, limit } => ClientMessage::Snapshot { seq, after, limit },
            Request::CursorOrder { a, b } => ClientMessage::CursorOrder { seq, a, b },
        };
        match encode(&message, FEED_FRAME_BOUND) {
            Ok(line) => line,
            Err(error) => unreachable!("a request of bounded cursors fits the frame: {error}"),
        }
    }
}

/// A checked answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The tail page `read` asked for.
    Tail(OutboxPage),
    /// The snapshot page `snapshot` asked for.
    Snapshot(SnapshotPage),
    /// The order `cursor_order` asked for.
    Order(Option<Ordering>),
}

/// Read the answer to `request`, sent as `seq`: the feed's answer or its
/// typed error. A page is checked against the request's limit
/// ([`check_tail`], [`SnapshotPage::check`]); an inconsistent page is the
/// feed's [`FeedError::Inconsistent`]. An answer of another `seq` or kind,
/// or a `refused` line, is a [`ClientError`].
pub fn decode_answer(
    line: &[u8],
    seq: u64,
    request: &Request,
) -> Result<Result<Answer, FeedError>, ClientError> {
    let message: ServerMessage = decode(line)?;
    let answered = match &message {
        ServerMessage::TailPage { seq, .. }
        | ServerMessage::SnapshotPage { seq, .. }
        | ServerMessage::CursorOrder { seq, .. }
        | ServerMessage::Error { seq, .. } => Some(*seq),
        ServerMessage::Ready { .. } | ServerMessage::Refused { .. } => None,
    };
    if let Some(answered) = answered
        && answered != seq
    {
        return Err(ClientError::Unexpected(
            "the answer's seq is not the request's",
        ));
    }
    match (request, message) {
        (_, ServerMessage::Refused { code, detail }) => Err(ClientError::Refused {
            code,
            detail: detail.into_string(),
        }),
        (_, ServerMessage::Error { error, .. }) => Ok(Err(FeedError::from(error))),
        (Request::Read { limit, .. }, ServerMessage::TailPage { page, .. }) => {
            Ok(check_tail(&page, *limit).map(|()| Answer::Tail(page)))
        }
        (Request::Snapshot { limit, .. }, ServerMessage::SnapshotPage { page, .. }) => {
            Ok(page.check(*limit).map(|()| Answer::Snapshot(page)))
        }
        (Request::CursorOrder { .. }, ServerMessage::CursorOrder { order, .. }) => {
            Ok(Ok(Answer::Order(order.map(Ordering::from))))
        }
        _ => Err(ClientError::Unexpected(
            "the answer's kind does not answer the request",
        )),
    }
}
