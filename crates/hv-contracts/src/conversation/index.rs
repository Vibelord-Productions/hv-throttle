//! The decisions-index row and its publisher contract (LNS-FR-16, XC-14,
//! HVS-FR-94; owner-decisions plan G3; agreed with Rocket!).
//!
//! An [`IndexRow`] is what a decision authority tells the service's
//! decisions index about one decision item at one revision. hv-agent (engine
//! authority) and the Lanes host (host authority) publish the same type, so
//! neither needs an edge to the other's crate.
//!
//! # The key
//!
//! [`IndexKey`] has one form per authority: an engine row (published by
//! hv-agent) is keyed by its native session id and request id, a host row
//! (published by the Lanes host) by the lane's [`LaneIdentity`] and the
//! prompt id. The wire form is tagged: `{"kind": "engine", "session",
//! "request"}` or `{"kind": "host", "lane", "prompt"}`; a key of neither form
//! is refused on decode. Every row also carries its `revision`. An engine row
//! carries `lane` when Lanes launched the engine, and `null` for a standalone
//! engine (Just me); a host row's lane is in its key, so its `lane` member is
//! `null` ([`IndexRowInvalid::LaneOutsideKey`]).
//!
//! # The publisher contract
//!
//! 1. **One row per prompt revision, the closing one included.** A publisher
//!    publishes a row when an item opens or moves to a new revision, and one
//!    more when it closes: `answered`, `withdrawn`, `expired` or
//!    `superseded` ([`IndexState`]).
//! 2. **At least once, from an outbox.** A row is written to the publisher's
//!    outbox when the authority's state changes and is offered until the
//!    index acknowledges it; the outbox, not the caller, retries.
//! 3. **Idempotent by a derived operation id.** [`IndexRow::publish_id`] is
//!    a pure function of `(key, revision, phase)`, where the phase is `open`
//!    or `closed`. In the Lanes host a prompt closes at the revision it was
//!    open at (lanes-core's close names "the revision clients saw open") and
//!    a reopen takes the next revision, so `(key, revision)` alone would make
//!    a close row a duplicate of its open row; the phase keeps the two apart,
//!    and a repeat of either row has the same id. The index applies a row
//!    once per id and keeps, per key, the row with the greatest
//!    `(revision, phase)` ([`IndexRow::supersedes`]).
//! 4. **`index_unavailable` retries with backoff from the outbox.** A
//!    publisher treats [`INDEX_UNAVAILABLE`] (and a transport failure) as
//!    retryable: the row stays in the outbox and is offered again after the
//!    publisher's backoff, a registered setting of its owner.
//! 5. **Publishing never blocks or fails the turn or custody.** The decision
//!    stays local and authoritative (the engine's compare-and-set, the
//!    host's custody); the index is derived. An index outage delays rows; it
//!    never delays, refuses or rolls back an answer.
//! 6. **Each authority publishes only its own items** ([`IndexKey::publisher`]):
//!    hv-agent publishes engine rows, the Lanes host host rows, so nothing is
//!    published twice when both run.
//! 7. **Spelling.** Members are snake_case; timestamps are integer Unix
//!    milliseconds with the `_unix_ms` suffix ([`IndexRow::observed_at_unix_ms`]
//!    is the publisher's clock when it observed the change).
//!
//! hv-agent's outbox and its publish-on-open and publish-on-close are
//! Rocket!'s, built against this type; the Lanes host's publisher is the
//! Lanes runtime's. Integration lists hv-agent and lanes-host as the callers
//! of `action.inbox.publish` (registry 0.14, A51 binary identity); this
//! module holds the row and the contract, and nothing of the registry.
//!
//! The types are pure: no clock read, no I/O and no lookup.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::envelope::{Authority, LaneIdentity, Routing, RoutingInvalid};
use crate::ident::{Digest, Id};
use crate::model::WireEnum;

/// The index's refusal a publisher retries with backoff from its outbox.
pub const INDEX_UNAVAILABLE: &str = "index_unavailable";

/// The largest encoded row [`decode`] reads, in bytes: a row is a key, a few
/// scalars and at most one routing block, far below this.
pub const INDEX_ROW_MAX_BYTES: usize = 16 * 1024;

/// The key of one decision item: one form per authority (module
/// documentation).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IndexKey {
    /// An engine-authority item, published by hv-agent.
    Engine {
        /// The native session id.
        session: Id,
        /// The engine's request id.
        request: Id,
    },
    /// A host-authority item, published by the Lanes host.
    Host {
        /// The lane.
        lane: LaneIdentity,
        /// The prompt id.
        prompt: Id,
    },
}

/// Who publishes a row: the authority its key names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Publisher {
    /// hv-agent, for engine rows.
    Engine,
    /// The Lanes host, for host rows.
    Host,
}

impl IndexKey {
    /// The one publisher of rows with this key (contract rule 6).
    pub fn publisher(&self) -> Publisher {
        match self {
            Self::Engine { .. } => Publisher::Engine,
            Self::Host { .. } => Publisher::Host,
        }
    }
}

/// What a decision item asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    /// A question with options.
    Question,
    /// A permission (approve or reject).
    Permission,
    /// Free input.
    Input,
    /// A Work result to accept or reject.
    Result,
}

impl WireEnum for DecisionKind {
    const ALL: &'static [Self] = &[Self::Question, Self::Permission, Self::Input, Self::Result];

    fn wire(self) -> &'static str {
        match self {
            Self::Question => "question",
            Self::Permission => "permission",
            Self::Input => "input",
            Self::Result => "result",
        }
    }
}

/// Where an item stands at the row's revision: open, or closed for one of
/// the four closing reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexState {
    /// Waiting for an answer.
    Open,
    /// Answered.
    Answered,
    /// Withdrawn by its producer (cancelled, its generation or lane gone).
    Withdrawn,
    /// Expired at its deadline.
    Expired,
    /// Replaced by a newer item.
    Superseded,
}

impl WireEnum for IndexState {
    const ALL: &'static [Self] = &[
        Self::Open,
        Self::Answered,
        Self::Withdrawn,
        Self::Expired,
        Self::Superseded,
    ];

    fn wire(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Answered => "answered",
            Self::Withdrawn => "withdrawn",
            Self::Expired => "expired",
            Self::Superseded => "superseded",
        }
    }
}

impl IndexState {
    /// The row's phase: `open`, or `closed` for every closing state.
    pub fn phase(self) -> Phase {
        match self {
            Self::Open => Phase::Open,
            Self::Answered | Self::Withdrawn | Self::Expired | Self::Superseded => Phase::Closed,
        }
    }
}

/// The phase that [`IndexRow::publish_id`] folds in beside the key and the
/// revision (contract rule 3). It orders `open` before `closed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The item is open at the revision.
    Open,
    /// The item closed at the revision.
    Closed,
}

/// One decisions-index row (module documentation).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexRow {
    /// The item's key.
    pub key: IndexKey,
    /// The item's revision, at least one.
    pub revision: NonZeroU64,
    /// An engine row's lane when Lanes launched the engine; `null` for a
    /// standalone engine and for every host row (the key names its lane).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub lane: Option<LaneIdentity>,
    /// What the item asks for.
    pub kind: DecisionKind,
    /// Open, or how it closed.
    pub state: IndexState,
    /// The publisher's clock when it observed the change, in Unix
    /// milliseconds.
    pub observed_at_unix_ms: u64,
    /// The routing block that applies at this revision (the
    /// `lanes.routing/1` sibling's); `null` is a lane-local item.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub routing: Option<Routing>,
}

/// A rule a decoded row breaks.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IndexRowInvalid {
    /// A host row carries a `lane` member: its key names the lane.
    #[error("a host row names its lane in its key, so its lane member is null")]
    LaneOutsideKey,
    /// The routing authority is not the key's: an engine row is decided by
    /// the engine of its own session, and a host row never by an engine.
    #[error("the routing authority disagrees with the {publisher} key")]
    AuthorityDisagrees {
        /// The key's form.
        publisher: &'static str,
    },
    /// The embedded routing block breaks a context-free routing rule.
    #[error("routing: {0}")]
    Routing(#[from] RoutingInvalid),
}

impl IndexRowInvalid {
    /// The refusal's wire word.
    pub fn code(&self) -> &'static str {
        match self {
            Self::LaneOutsideKey => "lane_outside_key",
            Self::AuthorityDisagrees { .. } => "authority_disagrees",
            Self::Routing(invalid) => invalid.code(),
        }
    }
}

/// Why [`decode`] or [`encode`] refused a row.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IndexRowError {
    /// More than [`INDEX_ROW_MAX_BYTES`] bytes.
    #[error("an index row of {len} bytes exceeds {INDEX_ROW_MAX_BYTES}")]
    TooLarge {
        /// The length.
        len: usize,
    },
    /// Not a row's shape.
    #[error("not an index row: {detail}")]
    Decode {
        /// Serde's message.
        detail: String,
    },
    /// A rule the row breaks.
    #[error(transparent)]
    Invalid(#[from] IndexRowInvalid),
}

/// The input [`IndexRow::publish_id`] hashes: compact JSON of the key, the
/// revision and the phase, in that member order. Tokens never need a JSON
/// escape, so the bytes are one spelling.
#[derive(Serialize)]
struct PublishIdInput<'a> {
    key: &'a IndexKey,
    revision: u64,
    phase: Phase,
}

impl IndexRow {
    /// The row's phase.
    pub fn phase(&self) -> Phase {
        self.state.phase()
    }

    /// The row's lane: the key's for a host row, the `lane` member for an
    /// engine row (absent for a standalone engine).
    pub fn lane(&self) -> Option<&LaneIdentity> {
        match &self.key {
            IndexKey::Host { lane, .. } => Some(lane),
            IndexKey::Engine { .. } => self.lane.as_ref(),
        }
    }

    /// The bytes [`IndexRow::publish_id`] hashes.
    pub fn publish_id_input(&self) -> Vec<u8> {
        let input = PublishIdInput {
            key: &self.key,
            revision: self.revision.get(),
            phase: self.phase(),
        };
        // A key of bounded tokens and two scalars always serializes.
        serde_json::to_vec(&input).unwrap_or_default()
    }

    /// The publish operation id (contract rule 3): `sha256:` and the hex
    /// SHA-256 of [`IndexRow::publish_id_input`]. The open row and the close
    /// row of one revision differ; a repeat of either is the same id.
    pub fn publish_id(&self) -> Digest {
        let text = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(self.publish_id_input()))
        );
        Digest::new(&text).expect("a SHA-256 hex digest is a payload digest")
    }

    /// Whether this row replaces `earlier` in the index: the same key at a
    /// greater `(revision, phase)`.
    pub fn supersedes(&self, earlier: &IndexRow) -> bool {
        self.key == earlier.key
            && (self.revision, self.phase()) > (earlier.revision, earlier.phase())
    }

    /// The row's rules: a host row's `lane` is `null`; an embedded routing
    /// block keeps the context-free routing rules and an authority that
    /// agrees with the key (an engine row's authority is the engine of its
    /// session; a host row's is a host or the service, never an engine).
    pub fn check(&self) -> Result<(), IndexRowInvalid> {
        if matches!(self.key, IndexKey::Host { .. }) && self.lane.is_some() {
            return Err(IndexRowInvalid::LaneOutsideKey);
        }
        if let Some(routing) = &self.routing {
            routing.check_shape()?;
            match (&self.key, &routing.authority) {
                (IndexKey::Engine { session, .. }, Authority::Engine(engine))
                    if engine == session => {}
                (IndexKey::Engine { .. }, _) => {
                    return Err(IndexRowInvalid::AuthorityDisagrees {
                        publisher: "engine",
                    });
                }
                (IndexKey::Host { .. }, Authority::Engine(_)) => {
                    return Err(IndexRowInvalid::AuthorityDisagrees { publisher: "host" });
                }
                (IndexKey::Host { .. }, _) => {}
            }
        }
        Ok(())
    }
}

/// Decode and check one row of at most [`INDEX_ROW_MAX_BYTES`] bytes.
pub fn decode(bytes: &[u8]) -> Result<IndexRow, IndexRowError> {
    if bytes.len() > INDEX_ROW_MAX_BYTES {
        return Err(IndexRowError::TooLarge { len: bytes.len() });
    }
    let row: IndexRow = serde_json::from_slice(bytes).map_err(|error| IndexRowError::Decode {
        detail: error.to_string(),
    })?;
    row.check()?;
    Ok(row)
}

/// Encode a checked row as compact JSON within [`INDEX_ROW_MAX_BYTES`].
pub fn encode(row: &IndexRow) -> Result<Vec<u8>, IndexRowError> {
    row.check()?;
    let bytes = serde_json::to_vec(row).map_err(|error| IndexRowError::Decode {
        detail: error.to_string(),
    })?;
    if bytes.len() > INDEX_ROW_MAX_BYTES {
        return Err(IndexRowError::TooLarge { len: bytes.len() });
    }
    Ok(bytes)
}
