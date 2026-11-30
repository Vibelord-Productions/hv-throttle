//! Session identity, aliases and the session registry port (PRD section
//! 5B.19, RKT-CM-8, T10; harness model HC-5 item 7).
//!
//! Three identities are never conflated: the native session id the harness
//! mints, the registry's session ULID, and the generated three-word alias.
//! Aliases and ULIDs are minted only by the registry owner, `hv-control`,
//! hv-service's library (`docs/implementation/port-architecture/rocket.md`
//! section 5; T10 names the context plane's registry as today's minting
//! authority). The engine registers through [`SessionRegistryPort`] and
//! observes; it never mints.
//! With the registry disabled the engine runs with the native id only.
//!
//! Observations are metadata only (DM-SESSION-OBSERVATION, T10): no
//! [`SessionObservation`] field can carry content.
//!
//! [`SessionIntrospectionPort`] is a second, separate question, asked on a
//! team server: who is the platform session a client presented. The caller
//! (the inference daemon, `hv-inferenced`) asks it; the service answers it
//! over its session-introspection socket. Its documents are
//! [`crate::identity::introspection`]'s (Integration ruling, 9 November
//! 2026: the types beside `PrincipalRef` and `GrantSubject`, the port here).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::conversation::session_list::ThreadRef;
use crate::ident::{BoundedVec, Generation, Opaque, PAGE_MAX_ITEMS};
use crate::identity::introspection::{IntrospectionAnswer, IntrospectionRequest};
use crate::ports::GrammarError;
use crate::ports::messaging::LaneAddress;

/// The prefix of a Rocket! native session id.
const NATIVE_PREFIX: &str = "rk_";
/// The Crockford base32 characters of a ULID body.
const ULID_CHARS: usize = 26;
/// The shortest and longest word of a session alias.
const ALIAS_WORD_CHARS: std::ops::RangeInclusive<usize> = 3..=12;
/// The words of a session alias.
const ALIAS_WORDS: usize = 3;
/// The longest custom session name, in characters (PRD section 5B.19).
const CUSTOM_NAME_MAX_CHARS: usize = 64;

/// Whether `c` is an uppercase Crockford base32 character: a digit or an
/// uppercase letter other than I, L, O and U.
fn is_crockford(c: char) -> bool {
    c.is_ascii_digit() || (c.is_ascii_uppercase() && !matches!(c, 'I' | 'L' | 'O' | 'U'))
}

fn is_crockford_body(text: &str) -> bool {
    text.len() == ULID_CHARS && text.chars().all(is_crockford)
}

macro_rules! grammar_string {
    ($(#[$meta:meta])* $name:ident, $grammar:literal, $check:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Parse a value, refusing any spelling outside the grammar.
            pub fn parse(text: &str) -> Result<$name, GrammarError> {
                let check: fn(&str) -> bool = $check;
                if check(text) {
                    Ok($name(text.to_owned()))
                } else {
                    Err(GrammarError { grammar: $grammar })
                }
            }

            /// The value as text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl TryFrom<String> for $name {
            type Error = GrammarError;

            fn try_from(text: String) -> Result<Self, GrammarError> {
                $name::parse(&text)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }
    };
}

grammar_string! {
    /// Rocket!'s native session id: `rk_` followed by 26 Crockford base32
    /// characters (uppercase digits and letters without I, L, O, U), 29
    /// bytes, in the lanes2 `token` alphabet. This is the registered grammar
    /// of PRD RKT-CM-8, `^rk_[0-9A-HJKMNP-TV-Z]{26}$`; Throttle's
    /// `validate_native_id` (T-ASK-4) is asked to adopt the same expression.
    /// The composition root mints it from time and entropy; the engine only
    /// validates it.
    ///
    /// ```
    /// use hv_contracts::ports::identity::NativeSessionId;
    ///
    /// assert!(NativeSessionId::parse("rk_01JC3X9V8Q7M5N4P2R1T0W6YZA").is_ok());
    /// assert!(NativeSessionId::parse("rk_01jc3x9v8q7m5n4p2r1t0w6yza").is_err());
    /// ```
    NativeSessionId,
    "native session id",
    |text| text
        .strip_prefix(NATIVE_PREFIX)
        .is_some_and(is_crockford_body)
}

grammar_string! {
    /// The registry's session ULID: 26 uppercase Crockford base32
    /// characters. Minted by `hv-control` only.
    SessionUlid,
    "session ULID",
    is_crockford_body
}

impl SessionUlid {
    /// The registration mint time encoded by the registry owner, in Unix
    /// milliseconds. The first ten Crockford digits carry the timestamp.
    pub fn registered_at_unix_ms(&self) -> u64 {
        const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        self.as_str().bytes().take(10).fold(0, |time, digit| {
            let value = CROCKFORD
                .iter()
                .position(|candidate| *candidate == digit)
                .expect("a validated Crockford digit");
            (time << 5) | value as u64
        })
    }
}

grammar_string! {
    /// The generated three-word session alias, `word-word-word`: lowercase
    /// ASCII letters, each word 3 to 12 of them. Minted by `hv-control` only.
    SessionAlias,
    "session alias",
    |text| {
        let words: Vec<&str> = text.split('-').collect();
        words.len() == ALIAS_WORDS
            && words.iter().all(|word| {
                ALIAS_WORD_CHARS.contains(&word.len())
                    && word.chars().all(|c| c.is_ascii_lowercase())
            })
    }
}

grammar_string! {
    /// A name a person chose for a session, unique among the principal's
    /// sessions (PRD section 5B.19): 1 to 64 characters, no control
    /// character, no leading `@` (which marks a lane address).
    CustomName,
    "custom session name",
    |text| {
        let count = text.chars().count();
        (1..=CUSTOM_NAME_MAX_CHARS).contains(&count)
            && !text.starts_with('@')
            && !text.chars().any(char::is_control)
    }
}

/// The longest canonical workspace root, in bytes (integration's ruling of
/// 22 November 2026 for row 5c-1a).
pub const WORKSPACE_ROOT_MAX_BYTES: usize = 4096;

/// The longest Lanes workspace id, in bytes: lanes-core's identifier bound
/// (`IDENT_MAX_BYTES`, `crates/lanes-core/src/ident/grammar.rs`).
pub const LANES_WORKSPACE_ID_MAX_BYTES: usize = 128;

/// Whether `text` is an absolute, canonical path within the bound: it begins
/// with `/`, holds no NUL, no empty segment (`//` or a trailing `/`, except
/// the root `/` itself) and no `.` or `..` segment, and is at most
/// [`WORKSPACE_ROOT_MAX_BYTES`] bytes.
fn is_canonical_root(text: &str) -> bool {
    if text.len() > WORKSPACE_ROOT_MAX_BYTES || text.contains('\0') {
        return false;
    }
    let Some(rest) = text.strip_prefix('/') else {
        return false;
    };
    rest.is_empty()
        || rest
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
}

/// Whether `text` is a Lanes workspace id: lanes-core's identifier grammar,
/// `[A-Za-z0-9_][A-Za-z0-9_.-]*`, 1 to [`LANES_WORKSPACE_ID_MAX_BYTES`]
/// bytes. The shared cases in `conformance/lanes-workspace-id/cases.json`
/// hold this grammar and lanes-core's together.
fn is_lanes_workspace_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    let first = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    bytes.len() <= LANES_WORKSPACE_ID_MAX_BYTES
        && bytes.first().is_some_and(first)
        && bytes
            .iter()
            .all(|byte| first(byte) || *byte == b'.' || *byte == b'-')
}

grammar_string! {
    /// The canonical root of a session's workspace: an absolute path on the
    /// person's own machine, canonicalised by the engine before it
    /// registers. A relative path, a `.` or `..` segment, an empty segment,
    /// NUL, or more than [`WORKSPACE_ROOT_MAX_BYTES`] bytes never parses
    /// (rocket-review's point 2 for row 5c-1a). It travels only over the
    /// local socket to the local service: no relay, phone or team-server
    /// encoder carries it (point 5).
    ///
    /// ```
    /// use hv_contracts::ports::identity::CanonicalWorkspaceRoot;
    ///
    /// assert!(CanonicalWorkspaceRoot::parse("/home/person/work").is_ok());
    /// assert!(CanonicalWorkspaceRoot::parse("work").is_err());
    /// ```
    CanonicalWorkspaceRoot,
    "canonical workspace root",
    is_canonical_root
}

grammar_string! {
    /// A Lanes workspace (board) id, as the registration names it. It
    /// mirrors lanes-core's `WorkspaceId::parse`, the reading of an EXISTING
    /// id: the first byte `[A-Za-z0-9_]`, then `[A-Za-z0-9_.-]`, at most
    /// [`LANES_WORKSPACE_ID_MAX_BYTES`] bytes. The 64-byte rule for a NEW
    /// workspace (`WorkspaceId::new_for_registration`) is not part of this
    /// form. The wire form is the plain string.
    ///
    /// ```
    /// use hv_contracts::ports::identity::LanesWorkspaceId;
    ///
    /// assert!(LanesWorkspaceId::parse("hypervibe").is_ok());
    /// assert!(LanesWorkspaceId::parse("-board").is_err());
    /// ```
    LanesWorkspaceId,
    "lanes workspace id",
    is_lanes_workspace_id
}

/// What the engine registers when a session starts (launcher-first
/// registration, T10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRegistration {
    /// The native session id the composition root minted.
    pub native_session_id: NativeSessionId,
    /// The harness, from the closed harness enum (PRD RKT-LN-10).
    pub harness: String,
    /// The Lanes workspace, when the session is embedded.
    pub workspace: Option<LanesWorkspaceId>,
    /// The registered lane address, when embedded (PRD RKT-LN-2). Metadata
    /// only.
    pub lane: Option<LaneAddress>,
    /// A compatibility child's parent (PRD RKT-LN-11). A child is recorded
    /// as an engine binding; no alias is minted for it.
    pub parent: Option<NativeSessionId>,
    /// The name a person asked for.
    pub custom_name: Option<CustomName>,
    /// The canonical workspace root, when the engine knows it. Absent on the
    /// wire when `None`, so an older registration still decodes. It is for
    /// the local service only (see [`CanonicalWorkspaceRoot`]). A new
    /// member: absent, never null (a present null is refused).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub workspace_root: Option<CanonicalWorkspaceRoot>,
}

/// What the registry answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionIdentity {
    /// The native session id.
    pub native_session_id: NativeSessionId,
    /// The registry's ULID; `None` when the registry is disabled.
    pub session_ulid: Option<SessionUlid>,
    /// The alias; `None` when the registry is disabled or has not minted
    /// one.
    pub alias: Option<SessionAlias>,
}

/// A reference to a session, as a person or a command names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum SessionRef {
    /// A native session id.
    Native(NativeSessionId),
    /// A registry ULID.
    Ulid(SessionUlid),
    /// A generated alias.
    Alias(SessionAlias),
    /// One word of an alias.
    Word(String),
    /// A custom name.
    Name(CustomName),
}

/// A resolved session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedSession {
    /// Its identities.
    pub identity: SessionIdentity,
    /// Whether another process holds it live. Resuming a live session is
    /// refused `session_live` (RKT-ASK-12).
    pub live_elsewhere: bool,
}

/// An opaque continuation token, using the shared opaque-token bound.
/// Callers return it unchanged to the same principal's registry.
pub type SessionCursor = Opaque;

/// A metadata-only view of an existing registry record. Identity types
/// are the same ones that registration and resolution use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRow {
    /// The native session id.
    pub native_session_id: NativeSessionId,
    /// The ULID minted by the registry owner.
    pub session_ulid: SessionUlid,
    /// The generated alias, absent for a compatibility child.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub alias: Option<SessionAlias>,
    /// The current custom name, when supplied.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub custom_name: Option<CustomName>,
    /// Registration mint time from the registry ULID, in Unix milliseconds.
    /// A resume or metadata update does not change it.
    pub registered_at_unix_ms: u64,
}

/// One principal's sessions in the order of the read that answered it:
/// ascending registration mint time, then ULID, from
/// [`SessionRegistryPort::list_own`]; descending from
/// [`SessionRegistryPort::list_own_newest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPage {
    /// At most the shared page bound of rows, with no foreign rows counted.
    pub rows: BoundedVec<SessionRow, PAGE_MAX_ITEMS>,
    /// Continuation after the last returned row in the order of the read
    /// that answered the page, absent at the end. It is for that read only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub next: Option<SessionCursor>,
}

/// A metadata-only observation of a session (DM-SESSION-OBSERVATION, T10).
/// It has no field for content.
///
/// `turn` is the ordinal `n` of the engine's turn key `turn-<n>`, carried
/// only by a `turn_started` observation (the turn ordinal of the project
/// binding log's `after_turn`; the coordinator's form of record, 23 November
/// 2026). It is absent when the engine does not send it, never `null`, and a
/// decode refuses it on any other kind. The engine mints the ordinal from one
/// counter per session that only rises, recovery included, so it orders a
/// session's turns as a number, never as text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SessionObservationWire", into = "SessionObservationWire")]
pub struct SessionObservation {
    /// The session.
    pub native_session_id: NativeSessionId,
    /// The engine generation.
    pub generation: Generation,
    /// What happened.
    pub kind: ObservationKind,
    /// When, as the caller's time.
    pub at_unix_ms: u64,
    /// The started turn's ordinal, on `turn_started` only.
    pub turn: Option<u64>,
}

/// The wire form of [`SessionObservation`]: the same members, `turn`
/// omitted when absent.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionObservationWire {
    native_session_id: NativeSessionId,
    generation: Generation,
    kind: ObservationKind,
    at_unix_ms: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    turn: Option<u64>,
}

impl TryFrom<SessionObservationWire> for SessionObservation {
    type Error = String;

    fn try_from(wire: SessionObservationWire) -> Result<Self, Self::Error> {
        if wire.turn.is_some() && wire.kind != ObservationKind::TurnStarted {
            return Err("a turn ordinal is carried by a turn_started observation only".to_owned());
        }
        Ok(Self {
            native_session_id: wire.native_session_id,
            generation: wire.generation,
            kind: wire.kind,
            at_unix_ms: wire.at_unix_ms,
            turn: wire.turn,
        })
    }
}

impl From<SessionObservation> for SessionObservationWire {
    fn from(observation: SessionObservation) -> Self {
        Self {
            native_session_id: observation.native_session_id,
            generation: observation.generation,
            kind: observation.kind,
            at_unix_ms: observation.at_unix_ms,
            turn: observation.turn,
        }
    }
}

/// One thread an engine minted in a session, as the engine reports it to the
/// session registry (the engine's thread report: S2's reader, form B as the
/// coordinator ruled on 23 November 2026). Every member is required.
///
/// The creation time identifies the thread for the life of its record: the
/// same report replays, and the same thread with another creation time is
/// refused. It is never shown to a person as a time and never orders
/// threads across sessions (rocket-review's boundary 9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadReport {
    /// The session the thread belongs to; the caller must have registered it.
    pub native_session_id: NativeSessionId,
    /// The thread's id as the engine minted it.
    pub thread: ThreadRef,
    /// When the engine started the thread: the time of its start event.
    pub created_at_unix_ms: u64,
}

/// What an observation reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    /// The session started.
    Started,
    /// The session resumed.
    Resumed,
    /// A turn started.
    TurnStarted,
    /// A turn ended.
    TurnCompleted,
    /// The session ended.
    Ended,
}

/// Why the registry refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum IdentityError {
    /// The registry is disabled. `rocket exec` maps it to the exit reason
    /// `registry_disabled`.
    #[error("registry disabled")]
    RegistryDisabled,
    /// The custom name is taken (contract value `exec.exit_reasons`,
    /// `session_name_taken`).
    #[error("session name taken")]
    SessionNameTaken,
    /// No such session.
    #[error("session not found")]
    NotFound,
    /// The session is live elsewhere (`session_live`).
    #[error("session live")]
    Live,
    /// The registry cannot be reached, or answered something the engine
    /// refuses.
    #[error("registry unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
    /// The request is malformed: a page limit outside `1..=PAGE_MAX_ITEMS`,
    /// or a cursor this registry did not issue for this scope or for this
    /// read. The same request always gets the same answer, so a caller never
    /// retries it.
    #[error("invalid registry request: {reason}")]
    Invalid {
        /// Why, for a person.
        reason: String,
    },
    /// This registry does not serve the method; nothing was read and nothing
    /// was written. It is what the provided body of a method added to the
    /// port answers, so a registry or a double that does not implement the
    /// method refuses by name and never answers another method's result
    /// under it. It says the REGISTRY cannot, never that the caller asked
    /// badly ([`IdentityError::Invalid`]) or that a retry may pass
    /// ([`IdentityError::Unavailable`]).
    #[error("this registry does not serve {method}; nothing was read")]
    Unsupported {
        /// The port method, by its name.
        method: crate::ident::Name,
    },
}

/// The name [`IdentityError::Unsupported`] carries for
/// [`SessionRegistryPort::list_own_newest`].
pub const LIST_OWN_NEWEST_METHOD: &str = "list_own_newest";

impl IdentityError {
    /// An [`IdentityError::Unsupported`] for the port method `method`. Every
    /// name this crate passes is a valid token (a test pins each); a text
    /// that is not one is refused [`IdentityError::Invalid`], so the call
    /// still refuses and reads nothing.
    pub fn unsupported(method: &'static str) -> IdentityError {
        match crate::ident::Name::new(method) {
            Ok(method) => IdentityError::Unsupported { method },
            Err(_) => IdentityError::Invalid {
                reason: format!("this registry does not serve {method}"),
            },
        }
    }
}

/// The session registry port. The registry mints ULIDs and aliases; the
/// engine registers once, observes, and resolves references.
pub trait SessionRegistryPort {
    /// Register a session. A disabled registry answers
    /// [`IdentityError::RegistryDisabled`].
    fn register(
        &mut self,
        registration: SessionRegistration,
    ) -> Result<SessionIdentity, IdentityError>;

    /// Record one metadata-only observation.
    fn observe(&mut self, observation: SessionObservation) -> Result<(), IdentityError>;

    /// Offer one advisory observation during shutdown. Return immediately.
    /// An adapter may accept it into a bounded queue. If the queue is full
    /// or closed, return an error so the caller can count the failed offer.
    /// The default declines the observation without calling [`Self::observe`].
    fn try_observe(&mut self, _observation: SessionObservation) -> Result<(), IdentityError> {
        Err(IdentityError::Unavailable {
            reason: "observation_not_confirmed".to_owned(),
        })
    }

    /// Resolve a reference to a session.
    fn resolve(&self, reference: &SessionRef) -> Result<ResolvedSession, IdentityError>;

    /// List only `caller`'s principal scope, as bound by the registry owner
    /// at construction. A different scope returns an empty page.
    ///
    /// Rows follow ascending registration mint time, then ULID. The cursor
    /// is exclusive and remains valid after restart and metadata updates.
    /// This is a live listing, not a snapshot: later registrations before
    /// the cursor are outside its continuation. A limit outside
    /// `1..=PAGE_MAX_ITEMS`, and a cursor this registry did not issue for
    /// this scope, are refused [`IdentityError::Invalid`].
    /// A disabled registry answers [`IdentityError::RegistryDisabled`].
    fn list_own(
        &self,
        caller: &str,
        after: Option<&SessionCursor>,
        limit: u32,
    ) -> Result<SessionPage, IdentityError>;

    /// [`SessionRegistryPort::list_own`] newest first: `caller`'s own
    /// sessions in descending registration mint time, then ULID, with the
    /// same scope, limit and live-listing rules. Its cursor continues this
    /// read only: a cursor of [`SessionRegistryPort::list_own`] given here,
    /// or one of this read given there, is refused
    /// [`IdentityError::Invalid`], never read the other way.
    ///
    /// The provided body reads nothing and refuses
    /// [`IdentityError::Unsupported`] with [`LIST_OWN_NEWEST_METHOD`]: the
    /// registry implements the read. A registry or a double that does not
    /// refuses by name and can never answer the ascending order under this
    /// method (the conversation list read newest first, VIBE-3848, 27
    /// November 2026).
    fn list_own_newest(
        &self,
        caller: &str,
        after: Option<&SessionCursor>,
        limit: u32,
    ) -> Result<SessionPage, IdentityError> {
        let _ = (caller, after, limit);
        Err(IdentityError::unsupported(LIST_OWN_NEWEST_METHOD))
    }

    /// Record the engine's report of one thread it minted in a registered
    /// session ([`ThreadReport`], form B). The report is create-only and
    /// keyed by the thread, as the registry's keeper rules: the same report
    /// replays as `Ok`, and the same thread with another creation time is
    /// refused [`IdentityError::Invalid`]. A session at the registry's
    /// per-session thread bound is refused [`IdentityError::Invalid`] too,
    /// since waiting does not clear it, and a session this registry did not
    /// register is [`IdentityError::NotFound`]. No refusal's reason names
    /// the thread or the session. `now_unix_ms` is the registry's record
    /// time, never the thread's creation time. The engine counts a failure
    /// and never stops a session over one.
    fn record_thread(
        &mut self,
        report: ThreadReport,
        now_unix_ms: u64,
    ) -> Result<(), IdentityError>;
}

/// Why a caller got no session-introspection answer at all. An answer that
/// came back, live or refused, is never one of these: a refusal is an
/// [`IntrospectionAnswer::Refused`], with its reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntrospectionError {
    /// No answer: the answerer is absent, refused the connection, closed
    /// before answering or did not answer in time. Says nothing about the
    /// bearer, and the caller may try again.
    #[error("the session introspection did not answer")]
    Unreachable,
    /// Something came back that is not one answer document: longer than
    /// [`crate::identity::introspection::MAX_ANSWER_BYTES`], not JSON, or
    /// breaking a rule of the schema (a live answer for a machine actor's
    /// session among them).
    #[error("the session introspection answer is not a valid answer")]
    InvalidAnswer,
}

/// The session-introspection port, from the caller's side: who is the
/// platform session a client presented, under the key that signed the
/// client's proof.
///
/// The caller verifies the client's DPoP proof against its own request
/// before it asks, and passes the RFC 7638 thumbprint of the signing key in
/// the request; an answer is live only for a session bound to that key. A
/// live answer names a person session only in v1 (a machine standing or a
/// device token is refused `scoped_session`), and the caller takes its
/// principal, role and session method from the answer, never from a field
/// its own client chose. The answerer on a team server is `hv-service`'s
/// socket (`apps/hv-service`, `introspection`); a caller's implementation
/// carries the request there and decodes the one answer.
pub trait SessionIntrospectionPort {
    /// Ask who `request`'s session is.
    fn introspect(
        &self,
        request: &IntrospectionRequest,
    ) -> Result<IntrospectionAnswer, IntrospectionError>;
}
