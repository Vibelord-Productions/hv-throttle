//! The `GraphFact` envelope: one owner fact as its store's outbox carries it
//! (SPEC-GL "Typed fact contract"; the peer agreements of L23).
//!
//! A [`GraphFact`] is the typed contents of an outbox fact's body
//! ([`OutboxFact::body`], `crate::ports::store`): the canonical bytes
//! [`encode`] gives, written by the owner in the same unit as the record it
//! describes, whose `fact_id` is the outbox fact's `fact_id`. It names its
//! vocabulary revision and closed [`FactKind`], its subject's identity tuple
//! (authority, family, owner-issued id), the subject's revision or the
//! observation's occurrence, typed refs with their edge kinds, the AR-3
//! identities, the owner's commit time, its access domain and a typed
//! payload of metadata, digests and extents. A payload never carries
//! content: no source text, no prompt, no tool output and no reasoning
//! bytes. Money is [`MicroDollars`], never a float.
//!
//! **Body and position.** The outbox assigns a fact's cursor when the unit
//! commits, after the owner wrote the body, and the projector reads it
//! later; neither the cursor nor the read time can be inside the body. An
//! [`ObservedFact`] joins the two: the body, its [`FactSource`] (the
//! [`StoreIdentity`] of the page it was read from and its [`OutboxCursor`])
//! and the time it was read. [`ObservedFact::from_outbox`] builds one from an
//! [`OutboxFact`], refusing a body that is not canonical or whose `fact_id`
//! is not the outbox fact's.
//!
//! **Identity.** `fact_id` is `sha256:` and the hex SHA-256 of the canonical
//! identity encoding ([`canonical_identity`]): a version line and one line
//! each for the kind, the subject's authority, family and id, and the
//! revision or occurrence. Every member is a token or a decimal, and a token
//! holds no line break, so the encoding is unambiguous. A redelivered fact
//! has the same id; two occurrences have two.
//!
//! `fact_id` does not include the store, its incarnation or the cursor: the
//! subject's authority namespace already scopes the owner-issued id, and a
//! restore or a new incarnation of the store must keep the same fact identity
//! so that a replayed fact deduplicates against the one already projected.
//!
//! **Two checks.** [`GraphFact::check`] refuses a fact that is malformed
//! whatever the vocabulary says: another vocabulary revision, a `fact_id`
//! that is not its identity's digest, an id outside its bound, a pending id
//! with a typed home or named twice. [`decode`] runs it. [`GraphFact::validate`]
//! then judges the fact against its kind's row of
//! [`crate::graph::vocab::FACT_KINDS`]. A fact missing a required identity,
//! or one whose subject, sequence, payload or refs contradict its row, is
//! quarantined as a coverage gap ([`Validation::Quarantine`]), never guessed
//! and never silently skipped. So is a fact whose subject id, or a ref
//! target's id, is not the canonical spelling of the identity its family is
//! keyed by ([`crate::graph::spelling`]): an edge that reaches the record
//! through that identity would not meet its node.
//!
//! **AR-3 homes.** The identities with an hv-contracts type travel typed in
//! [`FactIds`]: [`OperationId`], [`RunAttemptId`], [`AttemptId`],
//! [`PrincipalRef`], [`NativeSessionId`], the turn's bounded [`Id`],
//! [`CatalogRevision`] and [`JobId`]. The emitter stamps the session from
//! the session registry's id (the registered `rk_…` grammar that the
//! registry and Lanes' `lane_runs_session` join use) and the turn from the
//! engine's bounded turn id, with no conversion between them. The others
//! have no hv-contracts home yet. This module does not invent one: each
//! travels as a [`PendingId`] tagged with its [`RequiredId`] home and holding
//! the owner's own spelling of the id as a bounded token. When an owner
//! lands the type, its home moves from `pending` to a typed field in a new
//! vocabulary revision.
//!
//! **Feed gaps.** A store that cannot produce a fact for a source record,
//! because the record is gone, emits a `feed.gap.recorded` fact instead
//! ([`FeedGapPayload`]; SPEC-GL "Post-commit exporter", conditions 5 and 6).
//! Its subject is under the emitting store's authority, in the `feed.gap`
//! family, and its id is [`feed_gap_id`] of the payload's source and range,
//! so a re-export reproduces the same `fact_id`. Its occurrence is 1. Every
//! family it names must be of its subject's authority: [`decode`] refuses
//! one that is not, and an empty or repeated list.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::build::job::JobId;
use crate::eval::{DispositionWord, Outcome, RejectCategory};
use crate::graph::spelling::is_canonical_spelling;
use crate::graph::vocab::{
    Authority, EdgeKind, Endpoint, FactKind, GRAPH_VOCAB_REVISION, PayloadShape, RecordFamily,
    RequiredId, SequenceRule,
};
use crate::ident::{
    BoundError, BoundedVec, Digest, Generation, Id, LIST_MAX, Name, Opaque, OperationId, Revision,
    ShortText,
};
use crate::identity::{GrantSubject, MembershipRole, PrincipalRef};
use crate::model::{RequestClass, wire_enum};
use crate::money::MicroDollars;
use crate::ports::checkout::GitObjectId;
use crate::ports::identity::NativeSessionId;
use crate::ports::inference::{AttemptCostBasis, CatalogRevision, ReplayDispositionWord, Usage};
use crate::ports::store::{FACT_MAX_BYTES_DEFAULT, OutboxCursor, OutboxFact, StoreIdentity};
use crate::ports::work::{AttemptId, RunAttemptId};
use crate::run_receipt::{AttemptState, EstimateBasis, JobPurpose, JobState, LineCost};

/// The most refs one fact carries.
pub const FACT_REFS_MAX: usize = 16;
/// The most pending ids one fact carries: at most one per pending home.
pub const PENDING_IDS_MAX: usize = 16;
/// The most bytes an encoded fact may take: the store's default outbox fact
/// bound, `store.outbox.fact_max_bytes`. [`decode`] refuses more before
/// parsing.
pub const GRAPH_FACT_MAX_BYTES: usize = FACT_MAX_BYTES_DEFAULT;
/// The version line of the canonical identity encoding.
pub const FACT_ID_ENCODING: &str = "hv.graph.fact-id/1";
/// The version line of a feed gap's subject id encoding ([`feed_gap_id`]).
pub const FEED_GAP_ID_ENCODING: &str = "hv.graph.feed-gap-id/1";
/// The most record families one feed gap names. The largest authority,
/// `service`, has fewer families than this.
pub const FEED_GAP_FAMILIES_MAX: usize = 32;

/// A subject's identity tuple (SPEC-GL GL-03): the authority namespace, the
/// record family and the owner-issued id. A display name, alias, path or
/// title is never a subject id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    /// The authority namespace; it must be the family's
    /// ([`RecordFamily::authority`]).
    pub authority: Authority,
    /// The record family.
    pub family: RecordFamily,
    /// The owner-issued id, as the owner spells it.
    pub id: Id,
}

impl Subject {
    /// A subject of `family` under the family's own authority. A `feed.gap`
    /// subject has no family authority and is refused here: build it with
    /// [`FeedGapPayload::subject`].
    pub fn new(family: RecordFamily, id: &str) -> Result<Self, FactError> {
        let Some(authority) = family.authority() else {
            return Err(FactError::NoFamilyAuthority(family));
        };
        Ok(Self {
            authority,
            family,
            id: Id::new(id).map_err(|error| FactError::Bound {
                field: "subject.id",
                error,
            })?,
        })
    }
}

/// Which version of the subject, or which occurrence, a fact is
/// ([`SequenceRule`]). The wire form is `{"revision": n}` or
/// `{"occurrence": n}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Sequence {
    /// The owner's committed revision of a mutable record.
    Revision(Revision),
    /// The owner's occurrence number of an observation: for a turn, the
    /// engine's turn sequence; for a usage fact, the hv-inference store's
    /// `FactRow.id`, which is also its subject id; for a delivery attempt,
    /// its ordinal within the request. An occurrence is not a feed cursor.
    Occurrence(u64),
}

impl Sequence {
    /// The rule this sequence follows.
    pub fn rule(self) -> SequenceRule {
        match self {
            Sequence::Revision(_) => SequenceRule::Revision,
            Sequence::Occurrence(_) => SequenceRule::Occurrence,
        }
    }
}

/// One typed ref: an edge from the fact's subject to another subject.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactRef {
    /// The edge kind; the kind's row must list it with a ref target.
    pub edge: EdgeKind,
    /// The target subject; its family's node must be the edge's target
    /// node.
    pub target: Subject,
}

/// An identity with no hv-contracts type yet, carried under its AR-3 home
/// ("AR-3 home pending"). `id` is the owner's own spelling; this contract
/// defines no codec for it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingId {
    /// The home: a [`RequiredId`] whose [`RequiredId::is_pending_home`] is
    /// true.
    pub home: RequiredId,
    /// The owner's id.
    pub id: Id,
}

/// The AR-3 identities a fact carries. Every member is present on the wire;
/// an absent identity is `null`, and a pending id is listed once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactIds {
    /// The logical operation.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub operation_id: Option<OperationId>,
    /// The run attempt: Work's run and the attempt's number within it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub run_attempt: Option<RunAttemptId>,
    /// The tool attempt, as Work names it; bounded as an [`Id`] by
    /// [`GraphFact::check`].
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub attempt: Option<AttemptId>,
    /// The principal acting, deciding or owning.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub principal: Option<PrincipalRef>,
    /// The Rocket! session.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub session: Option<NativeSessionId>,
    /// The turn, as the engine's bounded id.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub turn: Option<Id>,
    /// The model catalogue revision a call was validated against.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub catalog_revision: Option<CatalogRevision>,
    /// The build job, as Reactor names it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub job: Option<JobId>,
    /// The identities whose AR-3 home is pending.
    pub pending: BoundedVec<PendingId, PENDING_IDS_MAX>,
}

impl FactIds {
    /// Whether the identity `id` is present.
    pub fn has(&self, id: RequiredId) -> bool {
        match id {
            RequiredId::OperationId => self.operation_id.is_some(),
            RequiredId::RunAttempt => self.run_attempt.is_some(),
            RequiredId::Attempt => self.attempt.is_some(),
            RequiredId::Principal => self.principal.is_some(),
            RequiredId::Session => self.session.is_some(),
            RequiredId::Turn => self.turn.is_some(),
            RequiredId::CatalogRevision => self.catalog_revision.is_some(),
            RequiredId::Job => self.job.is_some(),
            home => self.pending(home).is_some(),
        }
    }

    /// The pending id under `home`, if present.
    pub fn pending(&self, home: RequiredId) -> Option<&Id> {
        self.pending
            .iter()
            .find(|pending| pending.home == home)
            .map(|pending| &pending.id)
    }
}

wire_enum! {
    /// The scope of an access domain.
    pub enum DomainScope {
        /// One person's evidence domain: a Just me installation.
        Personal = "personal",
        /// One team deployment.
        Team = "team",
    }
}

/// The access domain a fact belongs to (SPEC-GL GL-04, L23 Q8): the
/// boundary a provider's whole query-visible content shares. The facade
/// authorizes whole domains, never rows.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessDomain {
    /// Personal or team.
    pub scope: DomainScope,
    /// The installation or team deployment id.
    pub id: Id,
}

/// A position in one store's outbox: the store, its incarnation and owner
/// epoch (a page's [`StoreIdentity`]) and an opaque [`OutboxCursor`]. It is
/// where a fact was read, and also one component of a read's required
/// source cut (`read::DerivedReadRequest::required_source_cut`): the same
/// shape and meaning, so one type.
/// Coverage is stated as "every fact up to this cursor of this store
/// incarnation". The cursor is a total order per store, and opaque: its
/// order is the owner's, never a number's or a string's. Only the owner's
/// feed can compare two cursors
/// ([`crate::graph::feed::FactFeed::cursor_order`]); without it, cursors
/// compare for equality only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactSource {
    /// The store, its incarnation and owner epoch.
    pub store: StoreIdentity,
    /// The fact's cursor in that incarnation.
    pub cursor: OutboxCursor,
}

wire_enum! {
    /// What a prompt-cache observation saw.
    pub enum CacheOutcome {
        /// The cache served a prefix.
        Hit = "hit",
        /// The cache served nothing.
        Miss = "miss",
        /// The call wrote a cache entry.
        Write = "write",
        /// The call did not use the cache.
        Bypass = "bypass",
        /// Throttle cannot say.
        Unknown = "unknown",
    }
}

/// A commission's metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionPayload {
    /// The Work task, as Work names it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub task: Option<Id>,
    /// The digest of the sealed TaskSpec revision.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub spec_digest: Option<Digest>,
    /// The source revision the commission starts from.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub base: Option<GitObjectId>,
}

/// A run attempt's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAttemptPayload {
    /// The attempt's number within the run, from 1.
    pub number: u32,
    /// Where the attempt is.
    pub state: AttemptState,
}

/// A tool attempt's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkAttemptPayload {
    /// Where the attempt is.
    pub state: AttemptState,
    /// The tool, when the attempt is a tool call.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tool: Option<Name>,
    /// The canonical digest of the call's arguments.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub arguments_digest: Option<Digest>,
}

/// Work's admission of a job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkJobPayload {
    /// What the job was admitted for.
    pub purpose: JobPurpose,
}

/// A proposed candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidatePayload {
    /// The candidate digest.
    pub candidate: GitObjectId,
    /// The base it was built on, when known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub base: Option<GitObjectId>,
}

/// A verdict's metadata ([`crate::eval::Verdict`] without its evidence
/// record, which stays in the owner's custody).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictPayload {
    /// The evaluation case.
    pub case: Id,
    /// The technical result.
    pub outcome: Outcome,
    /// The candidate digest the verdict binds.
    pub candidate: GitObjectId,
    /// The base revision the verdict binds.
    pub base: GitObjectId,
}

/// A disposition's metadata. The full record is [`crate::eval::Disposition`]
/// (C-10, the one definition) in the service's custody; the fact carries its
/// word ([`DispositionWord`], derived from it) and the rejection's category,
/// never the receiver's note. [`GraphFact::check`] refuses a category on an
/// acceptance and a rejection without one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispositionPayload {
    /// Accepted or rejected.
    pub decision: DispositionWord,
    /// The candidate digest decided on.
    pub candidate: GitObjectId,
    /// The rejection's category; `null` exactly when accepted.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub category: Option<RejectCategory>,
}

/// A grant's metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantPayload {
    /// Who the grant is for.
    pub subject: GrantSubject,
    /// What it grants, as the service names the scope.
    pub scope: Name,
    /// When it expires, in UTC milliseconds.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub expires_at_unix_ms: Option<u64>,
}

/// A membership's metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipPayload {
    /// The member's role.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub role: Option<MembershipRole>,
}

/// A model call's metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceCallPayload {
    /// The model that served the call.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<Name>,
    /// Why the call was made.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub request_class: Option<RequestClass>,
    /// The route Throttle used.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub route: Option<Name>,
}

/// One delivery attempt of a model call. Its subject id is
/// `<request_id>/a<ordinal>` and its occurrence is the ordinal: one counter
/// per request, from 1, covering header-stage and upstream attempts alike
/// ([`inference_attempt_id`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceAttemptPayload {
    /// The provider that served it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub provider: Option<Name>,
    /// The attempt's line cost ([`LineCost`], the run receipt's one home):
    /// settled, estimated (list price or conservative) or unknown with a
    /// reason. There is no pending kind of fact: a pending cost is
    /// [`LineCost::Unknown`] with
    /// [`crate::run_receipt::UnknownReason::PendingSettlement`], and
    /// it carries no amount.
    pub cost: LineCost,
    /// The capacity the cost is measured on, with its allocation and quota
    /// movement ([`AttemptCostBasis`], the inference port's one home).
    pub capacity: AttemptCostBasis,
}

/// A usage fact. Its subject id and occurrence are the hv-inference store's
/// `FactRow.id`. hv-inference's per-organization `fact_seq` is neither: it
/// is not a store-wide order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceUsagePayload {
    /// The tokens; a `null` count is unknown, never zero.
    pub tokens: Usage,
    /// The usage's line cost ([`LineCost`]).
    pub cost: LineCost,
    /// The tariff (pricing) revision the cost was computed under, when
    /// known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tariff_revision: Option<Name>,
}

/// The most cache-write buckets one cache fact carries.
pub const CACHE_WRITES_MAX: usize = 4;

/// The tokens a call wrote to the prompt cache for one lifetime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheWrite {
    /// The entry's lifetime, in seconds (300 or 3600 today).
    pub lifetime_s: u32,
    /// The tokens written.
    pub tokens: u64,
}

/// A prompt-cache observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceCachePayload {
    /// What the cache did.
    pub outcome: CacheOutcome,
    /// The tokens read from the cache; `null` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub read_tokens: Option<u64>,
    /// The tokens written, one entry per lifetime bucket; empty when
    /// unknown.
    pub write: BoundedVec<CacheWrite, CACHE_WRITES_MAX>,
}

wire_enum! {
    /// Where on the native route a request was refused: exactly the route's
    /// four stages. The `RefusalStage` of the Claim package (#541, package
    /// 26) in `ports::inference` replaces this type when it lands, as a type
    /// change on [`RequestRefusedPayload::stage`] with the same wire words,
    /// not a rename.
    pub enum RequestRefusalStage {
        /// The local socket refused the connection or the caller.
        Socket = "socket",
        /// Admission refused the request.
        Admission = "admission",
        /// The request body was refused.
        Body = "body",
        /// Dispatch refused the request.
        Dispatch = "dispatch",
    }
}

/// A refused request: where on the native route it was refused, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRefusedPayload {
    /// The refusal stage, a closed set.
    pub stage: RequestRefusalStage,
    /// The refusal reason, as the native route names it. Its closed set is
    /// throttle-runtime's to publish, alongside `RefusalStage`; until then
    /// it is a bounded word.
    pub reason: Name,
}

/// The store prefixes of a hold's subject id: a legacy reservation, or a
/// reserved-capacity dispatch. A hold's id names its store.
pub const HOLD_SUBJECT_PREFIXES: [&str; 2] = ["reservation:", "dispatch:"];

wire_enum! {
    /// Whether a settlement is final.
    pub enum Finality {
        /// Provisional: a correction may follow, as a new revision of the
        /// settled fact for the same hold.
        Provisional = "provisional",
        /// Final.
        Final = "final",
    }
}

wire_enum! {
    /// Why a hold was released.
    pub enum ReleaseReason {
        /// Released by its owner.
        Released = "released",
        /// Its lifetime ran out.
        Expired = "expired",
        /// The legacy sweep released it.
        Swept = "swept",
    }
}

/// A hold's settlement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldSettlement {
    /// The amount settled, as a [`LineCost`]: settled when observed, or
    /// estimated with [`EstimateBasis::Conservative`]. A conservative amount
    /// is never collapsed into a settled one, and a settlement is never
    /// [`EstimateBasis::Held`] ([`GraphFact::check`]).
    pub settled: LineCost,
    /// Provisional or final.
    pub finality: Finality,
    /// The tariff (pricing) revision the amount was computed under, when
    /// known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tariff_revision: Option<Name>,
}

/// A money hold at one state. The subject id is store-prefixed
/// ([`HOLD_SUBJECT_PREFIXES`]), and the revision is the hold's state
/// ordinal: placed is 1, and each settlement, correction or release takes
/// the next ordinal. `money.hold.placed` carries neither `settlement` nor
/// `release`; `money.hold.settled` carries `settlement` (a correction is a
/// new revision of it for the same hold); `money.hold.released` carries
/// `release`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoneyHoldPayload {
    /// The amount held: a pending liability, never a cost. ExplainCost reads
    /// it as [`LineCost::Estimated`] with [`EstimateBasis::Held`].
    pub held: MicroDollars,
    /// The settlement; `null` unless the fact is a settlement.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub settlement: Option<HoldSettlement>,
    /// Why the hold was released; `null` unless the fact is a release.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub release: Option<ReleaseReason>,
}

/// A reasoning reference's disposition. The bytes and the custody reference
/// stay in Throttle's custody; the fact carries no custody handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningPayload {
    /// What Throttle did with the artifact, as a word.
    pub disposition: ReplayDispositionWord,
    /// The model that produced the block.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub served_model: Option<Name>,
}

wire_enum! {
    /// The kind of retained context item.
    pub enum ContextItemKind {
        Document = "document",
        Code = "code",
        Conversation = "conversation",
        Instruction = "instruction",
        Tool = "tool",
        Derived = "derived",
    }
}

wire_enum! {
    /// The trust class assigned to a retained item.
    pub enum ContextTrustClass {
        Unverified = "unverified",
        Observed = "observed",
        Verified = "verified",
        Derived = "derived",
    }
}

wire_enum! {
    /// The retention class assigned to a retained item.
    pub enum ContextRetentionClass {
        Ephemeral = "ephemeral",
        Standard = "standard",
        Durable = "durable",
        Held = "held",
    }
}

wire_enum! {
    /// The range coordinate system of a context span.
    pub enum ContextRangeKind {
        Byte = "byte",
        Page = "page",
        Time = "time",
        Code = "code",
    }
}

wire_enum! {
    /// Whether a sealed snapshot includes all required records.
    pub enum ContextSnapshotCompleteness {
        Complete = "complete",
        Incomplete = "incomplete",
    }
}

wire_enum! {
    /// The role for which a context view was compiled.
    pub enum ContextViewRole {
        System = "system",
        User = "user",
        Agent = "agent",
        Tool = "tool",
    }
}

wire_enum! {
    /// The purpose for which a context view was compiled.
    pub enum ContextViewPurpose {
        Task = "task",
        Role = "role",
        Phase = "phase",
        Recall = "recall",
    }
}

wire_enum! {
    /// A category that was unavailable to a recall request.
    pub enum ContextUnavailableCategory {
        Withheld = "withheld",
        Missing = "missing",
        Expired = "expired",
        Unindexed = "unindexed",
    }
}

wire_enum! {
    /// The source coverage declared by a retained item revision.
    pub enum ContextCoverage {
        Complete = "complete",
        Partial = "partial",
        Unavailable = "unavailable",
    }
}

/// One owner watermark in a sealed snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextWatermark {
    /// The owner that supplied the watermark.
    pub owner: Name,
    /// The owner's opaque cut.
    pub cursor: Id,
}

/// A retained immutable context item revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextItemRevisionPayload {
    /// The retained item kind.
    pub kind: ContextItemKind,
    /// The owner of the source record.
    pub source_owner: Name,
    /// The owner's source record id, when published.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub source_record: Option<Id>,
    /// The source record revision, when published.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub source_revision: Option<Revision>,
    /// The digest of the retained item.
    pub content_digest: Digest,
    /// The producer's trust class.
    pub trust_class: ContextTrustClass,
    /// The time the producer observed the item.
    pub observed_at_unix_ms: u64,
    /// The item's valid time, when known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub valid_at_unix_ms: Option<u64>,
    /// The retention class.
    pub retention_class: ContextRetentionClass,
    /// The source coverage.
    pub coverage: ContextCoverage,
    /// The recipe that produced a derived revision, when present.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub recipe: Option<Name>,
    /// The recipe revision, when present.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub recipe_revision: Option<Revision>,
    /// The transformation model revision, when present.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub transformation_model_revision: Option<Name>,
    /// Omission classes recorded for a derived revision.
    pub omissions: BoundedVec<Id, LIST_MAX>,
}

/// A byte, page, time or code range of one item revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSpanPayload {
    /// The span coordinate system.
    pub range_kind: ContextRangeKind,
    /// The inclusive start coordinate.
    pub start: u64,
    /// The exclusive end coordinate.
    pub end: u64,
    /// The digest of the selected span.
    pub span_digest: Digest,
}

/// A sealed context snapshot manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSnapshotPayload {
    /// The source-owner watermark vector.
    pub owner_watermarks: BoundedVec<ContextWatermark, LIST_MAX>,
    /// Whether all required records were present.
    pub completeness: ContextSnapshotCompleteness,
    /// Retention holds that protect the snapshot's records.
    pub retention_hold_references: BoundedVec<Id, LIST_MAX>,
    /// The snapshot digest.
    pub snapshot_digest: Digest,
}

/// A compiled context view over a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextViewPayload {
    /// The principal for whom the view was compiled.
    pub principal: PrincipalRef,
    /// The view's role.
    pub role: ContextViewRole,
    /// The view's purpose.
    pub purpose: ContextViewPurpose,
    /// The registered budget setting id.
    pub budget_setting_id: Id,
    /// The compiler recipe revision.
    pub recipe_revision: Revision,
    /// The predecessor view refreshed into this view, when present.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub refresh_predecessor: Option<Id>,
}

/// A receipt for one bounded recall response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecallReceiptPayload {
    /// The scope used for the recall.
    pub scope_reference: Id,
    /// The source cut used for the recall.
    pub source_cut: Id,
    /// The index cut used for the recall.
    pub index_cut: Id,
    /// The ranking revision.
    pub ranking_revision: Revision,
    /// Categories that were unavailable.
    pub unavailable_categories: BoundedVec<ContextUnavailableCategory, LIST_MAX>,
    /// Whether the response was truncated.
    pub truncation: bool,
}

/// The vocabulary name for [`ContextItemRevisionPayload`].
pub type ContextItemRevision = ContextItemRevisionPayload;
/// The vocabulary name for [`ContextSpanPayload`].
pub type ContextSpan = ContextSpanPayload;
/// The vocabulary name for [`ContextViewPayload`].
pub type ContextView = ContextViewPayload;
/// The vocabulary name for [`RecallReceiptPayload`].
pub type RecallReceipt = RecallReceiptPayload;
/// The vocabulary name for [`ContextSnapshotPayload`].
pub type ContextSnapshot = ContextSnapshotPayload;
/// Short vocabulary aliases used by producer fixtures.
pub type TrustClass = ContextTrustClass;
/// Short vocabulary alias used by producer fixtures.
pub type RetentionClass = ContextRetentionClass;
/// Short vocabulary alias used by producer fixtures.
pub type SpanRangeKind = ContextRangeKind;
/// Short vocabulary alias used by producer fixtures.
pub type Completeness = ContextSnapshotCompleteness;
/// Short vocabulary alias used by producer fixtures.
pub type ViewRole = ContextViewRole;
/// Short vocabulary alias used by producer fixtures.
pub type ViewPurpose = ContextViewPurpose;
/// Short vocabulary alias used by producer fixtures.
pub type UnavailableCategory = ContextUnavailableCategory;

/// A context injection receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextInjectionPayload {
    /// The injected manifest's digest.
    pub manifest: Digest,
    /// The tokens the injection used, when measured.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tokens: Option<u64>,
}

/// A profile selection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSelectionPayload {
    /// The selected profile revision, when the registry states one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub profile_revision: Option<Revision>,
}

/// A replay report's extents. Provisional: Rocket! may still change these
/// members before the name freezes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayReportPayload {
    /// Reasoning blocks carried into the turn.
    pub carried: u32,
    /// Reasoning blocks lowered out of the turn.
    pub lowered: u32,
}

/// An attention item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttentionPayload {
    /// Why the lane needs attention, as Lanes names it.
    pub reason: Name,
}

/// A Reactor job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildJobPayload {
    /// What the job was admitted for, when Work admitted it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub purpose: Option<JobPurpose>,
    /// The job's state.
    pub state: JobState,
    /// The command's exit status, when it ran.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub exit_code: Option<i64>,
    /// The commit the job built.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub source_revision: Option<GitObjectId>,
}

/// A build artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPayload {
    /// The artifact's digest.
    pub digest: Digest,
    /// Its size in bytes.
    pub bytes: u64,
}

/// An evaluation run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalRunPayload {
    /// The evaluation case.
    pub case: Id,
    /// The candidate digest evaluated.
    pub candidate: GitObjectId,
    /// The base revision.
    pub base: GitObjectId,
}

/// A resource generation observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGenerationPayload {
    /// The observed generation.
    pub observed: Generation,
    /// The desired generation, when the owner states it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub desired: Option<Generation>,
}

/// A provider partition publication receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationPayload {
    /// The provider.
    pub provider: Id,
    /// The partition.
    pub partition: Id,
    /// The digest of the published batch.
    pub batch: Digest,
    /// How many facts the batch projected.
    pub facts: u64,
}

/// A completeness seal record. The seal itself is a
/// [`crate::graph::seal::ProjectionSeal`]; the record names it by digest and
/// declares the access domain it covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealRecordPayload {
    /// The seal's digest.
    pub seal: Digest,
    /// The access domain the seal covers.
    pub domain: AccessDomain,
    /// How many source store incarnations its watermark vector names.
    pub sources: u32,
}

wire_enum! {
    /// Why a graph rebuild ran.
    pub enum RebuildCause {
        /// An owner's tail answered `resync_required`.
        ResyncRequired = "resync_required",
        /// The vocabulary or projector revision changed.
        SchemaRevision = "schema_revision",
        /// An operator asked for it.
        Operator = "operator",
    }
}

/// A graph rebuild.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RebuildPayload {
    /// Why it ran.
    pub cause: RebuildCause,
}

wire_enum! {
    /// What a graph-maintenance job does.
    pub enum MaintenancePurpose {
        /// A bounded projection run.
        Projection = "projection",
        /// A rebuild from owner snapshots.
        Rebuild = "rebuild",
        /// A backfill of a new family or provider.
        Backfill = "backfill",
    }
}

/// A graph-maintenance job run as Work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceJobPayload {
    /// What the job does.
    pub purpose: MaintenancePurpose,
}

wire_enum! {
    /// Why a store's source records are gone (SPEC-GL "Post-commit
    /// exporter", conditions 5 and 6).
    pub enum FeedGapReason {
        /// The owner pruned the records before the store produced their
        /// facts, or after it did and before a snapshot regenerated them.
        SourcePruned = "source_pruned",
        /// The source was reset or restored, and the records before the
        /// reset are gone.
        SourceReset = "source_reset",
        /// The source cannot be read, and its records cannot be recovered.
        SourceUnavailable = "source_unavailable",
    }
}

/// A gap a store reported in its own source records: the feed contract's
/// way to say "these records are gone", so the projector reports the loss as
/// coverage and never as an empty answer. Its subject is under the emitting
/// store's authority, in the `feed.gap` family, with the id [`feed_gap_id`]
/// of `source`, `from` and `to`; its occurrence is 1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedGapPayload {
    /// The source whose records are gone, as the owner names it: a table,
    /// a journal or a stream.
    pub source: ShortText,
    /// The first lost position in the source, as the owner spells it;
    /// `null` when the gap starts at the source's beginning or the owner
    /// cannot say.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub from: Option<Opaque>,
    /// The last lost position in the source, as the owner spells it;
    /// `null` when the gap runs to the source's end or the owner cannot say.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub to: Option<Opaque>,
    /// Why the records are gone.
    pub reason: FeedGapReason,
    /// The record families whose records the gap covers: at least one, none
    /// twice, each of the subject's authority.
    pub families: BoundedVec<RecordFamily, FEED_GAP_FAMILIES_MAX>,
}

impl FeedGapPayload {
    /// The subject a store of `authority` reports this gap under: the
    /// `feed.gap` family and [`feed_gap_id`] of the gap's source and range.
    pub fn subject(&self, authority: Authority) -> Subject {
        Subject {
            authority,
            family: RecordFamily::FeedGap,
            id: feed_gap_id(&self.source, self.from.as_ref(), self.to.as_ref()),
        }
    }
}

/// The input of [`feed_gap_id`], in wire order.
#[derive(Serialize)]
struct FeedGapIdBody<'a> {
    source: &'a ShortText,
    from: Option<&'a Opaque>,
    to: Option<&'a Opaque>,
}

/// A feed gap's subject id: `sha256:` and the hex SHA-256 of
/// [`FEED_GAP_ID_ENCODING`], a line break and the compact JSON object
/// `{"source":…,"from":…,"to":…}` (an absent end is `null`). JSON escapes
/// every character that could make two inputs one encoding, so the id is
/// unambiguous, and it depends on nothing but the gap's source and range: a
/// re-export of the same gap reproduces the same id and the same `fact_id`.
/// The subject's authority scopes it, so two owners' equal ranges are two
/// subjects.
pub fn feed_gap_id(source: &ShortText, from: Option<&Opaque>, to: Option<&Opaque>) -> Id {
    let mut bytes = format!("{FEED_GAP_ID_ENCODING}\n").into_bytes();
    match serde_json::to_vec(&FeedGapIdBody { source, from, to }) {
        Ok(json) => bytes.extend_from_slice(&json),
        Err(error) => unreachable!("a feed gap id body always encodes: {error}"),
    }
    let digest = sha256_digest(&bytes);
    match Id::new(digest.as_str()) {
        Ok(id) => id,
        Err(error) => unreachable!("a payload digest is an id: {error}"),
    }
}

/// A fact's typed payload, tagged by its [`PayloadShape`] in `shape`. The
/// kind's row names the shape it must carry. Every shape refuses unknown
/// members, `none` included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "shape", rename_all = "snake_case", deny_unknown_fields)]
pub enum FactPayload {
    /// No payload: `{"shape": "none"}` and nothing else.
    None {},
    /// A commission.
    Commission(CommissionPayload),
    /// A run attempt.
    RunAttempt(RunAttemptPayload),
    /// A tool attempt.
    WorkAttempt(WorkAttemptPayload),
    /// Work's admission of a job.
    WorkJob(WorkJobPayload),
    /// A candidate.
    Candidate(CandidatePayload),
    /// A verdict.
    Verdict(VerdictPayload),
    /// A disposition.
    Disposition(DispositionPayload),
    /// A grant.
    Grant(GrantPayload),
    /// A membership.
    Membership(MembershipPayload),
    /// A model call.
    InferenceCall(InferenceCallPayload),
    /// A delivery attempt.
    InferenceAttempt(InferenceAttemptPayload),
    /// A usage fact.
    InferenceUsage(InferenceUsagePayload),
    /// A cache observation.
    InferenceCache(InferenceCachePayload),
    /// A money hold.
    MoneyHold(MoneyHoldPayload),
    /// A reasoning reference.
    Reasoning(ReasoningPayload),
    /// A context snapshot.
    ContextSnapshot(ContextSnapshotPayload),
    /// A retained context item revision.
    ContextItemRevision(ContextItemRevisionPayload),
    /// A context span.
    ContextSpan(ContextSpanPayload),
    /// A compiled context view.
    ContextView(ContextViewPayload),
    /// A recall receipt.
    RecallReceipt(RecallReceiptPayload),
    /// A context injection.
    ContextInjection(ContextInjectionPayload),
    /// A profile selection.
    ProfileSelection(ProfileSelectionPayload),
    /// A replay report.
    ReplayReport(ReplayReportPayload),
    /// An attention item.
    Attention(AttentionPayload),
    /// A Reactor job.
    BuildJob(BuildJobPayload),
    /// A build artifact.
    Artifact(ArtifactPayload),
    /// An evaluation run.
    EvalRun(EvalRunPayload),
    /// A resource generation.
    ResourceGeneration(ResourceGenerationPayload),
    /// A refused request.
    RequestRefused(RequestRefusedPayload),
    /// A provider partition publication.
    Publication(PublicationPayload),
    /// A completeness seal record.
    SealRecord(SealRecordPayload),
    /// A graph rebuild.
    Rebuild(RebuildPayload),
    /// A graph-maintenance job.
    MaintenanceJob(MaintenanceJobPayload),
    /// A feed gap.
    FeedGap(FeedGapPayload),
}

impl FactPayload {
    /// Refuse a payload that contradicts itself: a disposition whose
    /// category is present on an acceptance or absent on a rejection, a
    /// hold settlement that is a held amount, or a feed gap that names no
    /// family or one family twice.
    pub fn check(&self) -> Result<(), FactError> {
        match self {
            FactPayload::Disposition(disposition) => {
                let rejected = disposition.decision == DispositionWord::Rejected;
                if rejected != disposition.category.is_some() {
                    return Err(FactError::Payload(
                        "a disposition's category is null exactly when it is accepted",
                    ));
                }
            }
            FactPayload::MoneyHold(MoneyHoldPayload {
                settlement: Some(settlement),
                ..
            }) => {
                if matches!(
                    settlement.settled,
                    LineCost::Estimated {
                        basis: EstimateBasis::Held,
                        ..
                    }
                ) {
                    return Err(FactError::Payload("a settlement is never a held amount"));
                }
            }
            FactPayload::FeedGap(gap) => {
                if gap.families.is_empty() {
                    return Err(FactError::Payload("a feed gap names at least one family"));
                }
                for (index, family) in gap.families.iter().enumerate() {
                    if gap.families[..index].contains(family) {
                        return Err(FactError::Payload("a feed gap names a family twice"));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The payload's shape.
    pub fn shape(&self) -> PayloadShape {
        match self {
            FactPayload::None {} => PayloadShape::None,
            FactPayload::Commission(_) => PayloadShape::Commission,
            FactPayload::RunAttempt(_) => PayloadShape::RunAttempt,
            FactPayload::WorkAttempt(_) => PayloadShape::WorkAttempt,
            FactPayload::WorkJob(_) => PayloadShape::WorkJob,
            FactPayload::Candidate(_) => PayloadShape::Candidate,
            FactPayload::Verdict(_) => PayloadShape::Verdict,
            FactPayload::Disposition(_) => PayloadShape::Disposition,
            FactPayload::Grant(_) => PayloadShape::Grant,
            FactPayload::Membership(_) => PayloadShape::Membership,
            FactPayload::InferenceCall(_) => PayloadShape::InferenceCall,
            FactPayload::InferenceAttempt(_) => PayloadShape::InferenceAttempt,
            FactPayload::InferenceUsage(_) => PayloadShape::InferenceUsage,
            FactPayload::InferenceCache(_) => PayloadShape::InferenceCache,
            FactPayload::MoneyHold(_) => PayloadShape::MoneyHold,
            FactPayload::Reasoning(_) => PayloadShape::Reasoning,
            FactPayload::ContextSnapshot(_) => PayloadShape::ContextSnapshot,
            FactPayload::ContextItemRevision(_) => PayloadShape::ContextItemRevision,
            FactPayload::ContextSpan(_) => PayloadShape::ContextSpan,
            FactPayload::ContextView(_) => PayloadShape::ContextView,
            FactPayload::RecallReceipt(_) => PayloadShape::RecallReceipt,
            FactPayload::ContextInjection(_) => PayloadShape::ContextInjection,
            FactPayload::ProfileSelection(_) => PayloadShape::ProfileSelection,
            FactPayload::ReplayReport(_) => PayloadShape::ReplayReport,
            FactPayload::Attention(_) => PayloadShape::Attention,
            FactPayload::BuildJob(_) => PayloadShape::BuildJob,
            FactPayload::Artifact(_) => PayloadShape::Artifact,
            FactPayload::EvalRun(_) => PayloadShape::EvalRun,
            FactPayload::ResourceGeneration(_) => PayloadShape::ResourceGeneration,
            FactPayload::RequestRefused(_) => PayloadShape::RequestRefused,
            FactPayload::Publication(_) => PayloadShape::Publication,
            FactPayload::SealRecord(_) => PayloadShape::SealRecord,
            FactPayload::Rebuild(_) => PayloadShape::Rebuild,
            FactPayload::MaintenanceJob(_) => PayloadShape::MaintenanceJob,
            FactPayload::FeedGap(_) => PayloadShape::FeedGap,
        }
    }
}

/// One owner fact: the typed contents of one outbox fact's body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphFact {
    /// [`GRAPH_VOCAB_REVISION`].
    pub vocab: u32,
    /// The kind.
    pub kind: FactKind,
    /// The digest of the canonical identity ([`fact_id`]).
    pub fact_id: Digest,
    /// The subject.
    pub subject: Subject,
    /// The revision or occurrence.
    pub sequence: Sequence,
    /// The typed refs.
    pub refs: BoundedVec<FactRef, FACT_REFS_MAX>,
    /// The AR-3 identities.
    pub ids: FactIds,
    /// When the owner committed the record, in UTC milliseconds.
    pub source_at_unix_ms: u64,
    /// The access domain.
    pub domain: AccessDomain,
    /// The typed payload.
    pub payload: FactPayload,
}

/// The canonical identity encoding of (kind, subject, revision or
/// occurrence): six lines, each ending in a line feed.
///
/// ```text
/// hv.graph.fact-id/1
/// kind=<kind>
/// authority=<authority>
/// family=<family>
/// id=<subject id>
/// revision=<decimal>        or        occurrence=<decimal>
/// ```
pub fn canonical_identity(kind: FactKind, subject: &Subject, sequence: Sequence) -> String {
    let sequence = match sequence {
        Sequence::Revision(revision) => format!("revision={}", revision.0),
        Sequence::Occurrence(occurrence) => format!("occurrence={occurrence}"),
    };
    format!(
        "{FACT_ID_ENCODING}\nkind={kind}\nauthority={}\nfamily={}\nid={}\n{sequence}\n",
        subject.authority,
        subject.family,
        subject.id.as_str(),
    )
}

/// The `fact_id` of (kind, subject, revision or occurrence): `sha256:` and
/// the hex SHA-256 of [`canonical_identity`].
pub fn fact_id(kind: FactKind, subject: &Subject, sequence: Sequence) -> Digest {
    sha256_digest(canonical_identity(kind, subject, sequence).as_bytes())
}

/// `sha256:` and the lowercase hex SHA-256 of `bytes`.
pub(crate) fn sha256_digest(bytes: &[u8]) -> Digest {
    let text = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    match Digest::new(&text) {
        Ok(digest) => digest,
        Err(error) => unreachable!("a SHA-256 in lowercase hex is a payload digest: {error}"),
    }
}

/// The subject id of delivery attempt `ordinal` of request `request_id`:
/// `<request_id>/a<ordinal>`.
pub fn inference_attempt_id(request_id: &str, ordinal: u64) -> String {
    format!("{request_id}/a{ordinal}")
}

/// Why a fact was refused before validation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FactError {
    /// A subject of a family with no authority of its own (`feed.gap`) was
    /// built without one ([`Subject::new`]).
    #[error("graph fact: family {0} has no authority of its own")]
    NoFamilyAuthority(RecordFamily),
    /// The fact names another vocabulary revision.
    #[error("graph fact: vocabulary revision {found}, expected {expected}", expected = GRAPH_VOCAB_REVISION)]
    Vocab {
        /// The revision it names.
        found: u32,
    },
    /// `fact_id` is not the digest of the fact's canonical identity.
    #[error("graph fact: fact_id is not the digest of its identity (expected {expected})")]
    FactId {
        /// The digest the identity gives.
        expected: Digest,
    },
    /// A value is outside its bound.
    #[error("graph fact: {field}: {error}")]
    Bound {
        /// The field.
        field: &'static str,
        /// The bound it broke.
        error: BoundError,
    },
    /// A pending id names a home that has a typed field.
    #[error("graph fact: {0} has a typed field and is not a pending home")]
    TypedHome(RequiredId),
    /// A pending home is listed twice.
    #[error("graph fact: pending home {0} is listed twice")]
    DuplicatePending(RequiredId),
    /// A ref is listed twice.
    #[error("graph fact: a ref is listed twice")]
    DuplicateRef,
    /// The payload contradicts itself.
    #[error("graph fact: payload: {0}")]
    Payload(&'static str),
    /// The encoded fact is larger than [`GRAPH_FACT_MAX_BYTES`].
    #[error("graph fact: {len} bytes exceed the {max}-byte bound", max = GRAPH_FACT_MAX_BYTES)]
    TooLarge {
        /// The refused length.
        len: usize,
    },
    /// The body is a fact, but not in its canonical encoding ([`encode`]).
    #[error("graph fact: the body is not the canonical encoding")]
    NotCanonical,
    /// The body's `fact_id` is not the outbox fact's.
    #[error("graph fact: the body's fact_id {body} is not the outbox fact's {outbox}")]
    OutboxFactId {
        /// The outbox fact's id.
        outbox: Digest,
        /// The body's id.
        body: Digest,
    },
    /// The bytes are not a fact.
    #[error("graph fact: {detail}")]
    Decode {
        /// The decoder's error.
        detail: String,
    },
}

wire_enum! {
    /// Why a fact was quarantined.
    pub enum QuarantineReason {
        /// A required identity is missing.
        MissingRequiredId = "missing_required_id",
        /// The subject's authority or family is not the kind's, or its id
        /// is not the one the kind derives (a hold's prefix, a delivery
        /// attempt's ordinal, a feed gap's [`feed_gap_id`] at occurrence 1).
        /// The projector also quarantines a feed gap whose subject's
        /// authority is not the emitting store's.
        SubjectMismatch = "subject_mismatch",
        /// A revision where the kind takes an occurrence, or the reverse.
        SequenceMismatch = "sequence_mismatch",
        /// The payload's shape is not the kind's.
        PayloadMismatch = "payload_mismatch",
        /// A ref's edge kind is not one the kind takes from a ref.
        EdgeNotAllowed = "edge_not_allowed",
        /// A ref's target is not a node of the edge's target kind.
        EdgeEndpointMismatch = "edge_endpoint_mismatch",
        /// A required ref edge has no ref.
        MissingRequiredRef = "missing_required_ref",
        /// The subject id, or a ref target's id, is not the canonical
        /// spelling of the identity its family is keyed by
        /// ([`crate::graph::spelling`]): the edges that reach the record
        /// through that identity would not meet its node.
        NotCanonicalId = "not_canonical_id",
    }
}

/// The result of judging a fact against its kind's row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validation {
    /// The fact satisfies its row.
    Valid,
    /// The fact is quarantined as a producer error and a coverage gap. It is
    /// never projected, and the watermark of its source does not pass it as
    /// complete.
    Quarantine {
        /// The missing required identities, in the row's order; empty when
        /// the reason is not [`QuarantineReason::MissingRequiredId`].
        missing: Vec<RequiredId>,
        /// Why.
        reason: QuarantineReason,
    },
}

impl Validation {
    fn quarantine(reason: QuarantineReason) -> Validation {
        Validation::Quarantine {
            missing: Vec::new(),
            reason,
        }
    }

    /// Whether the fact is valid.
    pub fn is_valid(&self) -> bool {
        matches!(self, Validation::Valid)
    }
}

impl GraphFact {
    /// The digest this fact's canonical identity gives.
    pub fn expected_fact_id(&self) -> Digest {
        fact_id(self.kind, &self.subject, self.sequence)
    }

    /// Refuse a malformed fact: another vocabulary revision, a `fact_id`
    /// that is not its identity's digest, a tool attempt id outside the
    /// [`Id`] bound, a pending id with a typed home or listed twice, or
    /// a ref listed twice, a payload that contradicts itself
    /// ([`FactPayload::check`]), or a feed gap that names a family of
    /// another authority than its subject's: the emitting store's.
    pub fn check(&self) -> Result<(), FactError> {
        if self.vocab != GRAPH_VOCAB_REVISION {
            return Err(FactError::Vocab { found: self.vocab });
        }
        let expected = self.expected_fact_id();
        if self.fact_id != expected {
            return Err(FactError::FactId { expected });
        }
        if let Some(attempt) = &self.ids.attempt {
            Id::new(&attempt.0).map_err(|error| FactError::Bound {
                field: "ids.attempt",
                error,
            })?;
        }
        let mut homes: Vec<RequiredId> = Vec::new();
        for pending in &self.ids.pending {
            if !pending.home.is_pending_home() {
                return Err(FactError::TypedHome(pending.home));
            }
            if homes.contains(&pending.home) {
                return Err(FactError::DuplicatePending(pending.home));
            }
            homes.push(pending.home);
        }
        for (index, reference) in self.refs.iter().enumerate() {
            if self.refs[..index].contains(reference) {
                return Err(FactError::DuplicateRef);
            }
        }
        self.payload.check()?;
        if let FactPayload::FeedGap(gap) = &self.payload
            && gap
                .families
                .iter()
                .any(|family| family.authority() != Some(self.subject.authority))
        {
            return Err(FactError::Payload(
                "a feed gap names a family of another authority than the emitting store's",
            ));
        }
        Ok(())
    }

    /// Whether the payload's state fits the kind: a money hold's settlement
    /// and release members follow its transition ([`MoneyHoldPayload`]).
    fn payload_fits_kind(&self) -> bool {
        let FactPayload::MoneyHold(hold) = &self.payload else {
            return true;
        };
        match self.kind {
            FactKind::MoneyHoldPlaced => hold.settlement.is_none() && hold.release.is_none(),
            FactKind::MoneyHoldSettled => hold.settlement.is_some() && hold.release.is_none(),
            FactKind::MoneyHoldReleased => hold.release.is_some(),
            _ => false,
        }
    }

    /// Whether the subject id has the form its kind defines: a store-prefixed
    /// hold id, `<request_id>/a<ordinal>` for a delivery attempt, or a feed
    /// gap's [`feed_gap_id`] at occurrence 1.
    fn subject_id_fits_kind(&self) -> bool {
        let id = self.subject.id.as_str();
        match self.kind {
            FactKind::MoneyHoldPlaced
            | FactKind::MoneyHoldSettled
            | FactKind::MoneyHoldReleased => HOLD_SUBJECT_PREFIXES
                .iter()
                .any(|prefix| id.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty())),
            FactKind::InferenceAttemptRecorded => {
                let (Some(request), Sequence::Occurrence(ordinal)) =
                    (self.ids.pending(RequiredId::Request), self.sequence)
                else {
                    return false;
                };
                ordinal >= 1 && id == inference_attempt_id(request.as_str(), ordinal)
            }
            FactKind::FeedGapRecorded => {
                let FactPayload::FeedGap(gap) = &self.payload else {
                    return false;
                };
                self.sequence == Sequence::Occurrence(1)
                    && id == feed_gap_id(&gap.source, gap.from.as_ref(), gap.to.as_ref()).as_str()
            }
            _ => true,
        }
    }

    /// Whether the subject id and every ref target's id are in the
    /// canonical spelling of the identity their family is keyed by
    /// ([`crate::graph::spelling`]). A subject whose family is keyed by an
    /// identity the fact carries must equal that identity's spelling; one
    /// whose identity the fact does not carry, and every ref target in a
    /// keyed family, must be in the identity's canonical form.
    fn ids_are_canonical(&self) -> bool {
        let subject = self.subject.id.as_str();
        let subject_canonical = match self.subject.family.keyed_by() {
            None => true,
            Some(key) => match self.ids.canonical_subject(key) {
                Some(Ok(spelled)) => spelled.as_str() == subject,
                Some(Err(_)) => false,
                None => is_canonical_spelling(key, subject),
            },
        };
        subject_canonical
            && self.refs.iter().all(|reference| {
                reference
                    .target
                    .family
                    .keyed_by()
                    .is_none_or(|key| is_canonical_spelling(key, reference.target.id.as_str()))
            })
    }

    /// Judge the fact against its kind's row of
    /// [`crate::graph::vocab::FACT_KINDS`]. The checks run in this order,
    /// and the first that fails gives the reason: the subject's authority
    /// and family, the sequence rule, the payload shape, the refs' edge
    /// kinds and targets, the required identities (all missing ones are
    /// listed), the subject id's form, the canonical spelling of the
    /// subject id and the ref targets' ids, and the required ref edges.
    pub fn validate(&self) -> Validation {
        let row = self.kind.row();
        if self.subject.family != row.family || !row.family.admits(self.subject.authority) {
            return Validation::quarantine(QuarantineReason::SubjectMismatch);
        }
        if self.sequence.rule() != row.sequence {
            return Validation::quarantine(QuarantineReason::SequenceMismatch);
        }
        if self.payload.shape() != row.payload || !self.payload_fits_kind() {
            return Validation::quarantine(QuarantineReason::PayloadMismatch);
        }
        for reference in &self.refs {
            let Some(rule) = row
                .edges
                .iter()
                .find(|rule| rule.edge == reference.edge && rule.to == Endpoint::Ref)
            else {
                return Validation::quarantine(QuarantineReason::EdgeNotAllowed);
            };
            let (_, target) = rule.edge.endpoints();
            let family = reference.target.family;
            if family.node() != Some(target) || !family.admits(reference.target.authority) {
                return Validation::quarantine(QuarantineReason::EdgeEndpointMismatch);
            }
        }
        let missing: Vec<RequiredId> = row
            .required
            .iter()
            .copied()
            .filter(|id| !self.ids.has(*id))
            .collect();
        if !missing.is_empty() {
            return Validation::Quarantine {
                missing,
                reason: QuarantineReason::MissingRequiredId,
            };
        }
        if !self.subject_id_fits_kind() {
            return Validation::quarantine(QuarantineReason::SubjectMismatch);
        }
        if !self.ids_are_canonical() {
            return Validation::quarantine(QuarantineReason::NotCanonicalId);
        }
        let ref_missing = row.edges.iter().any(|rule| {
            rule.required
                && rule.to == Endpoint::Ref
                && !self
                    .refs
                    .iter()
                    .any(|reference| reference.edge == rule.edge)
        });
        if ref_missing {
            return Validation::quarantine(QuarantineReason::MissingRequiredRef);
        }
        Validation::Valid
    }
}

/// Decode one fact from compact or pretty JSON, refusing more than
/// [`GRAPH_FACT_MAX_BYTES`] before parsing, and [`GraphFact::check`] it.
/// Validation against the vocabulary is a separate step.
pub fn decode(bytes: &[u8]) -> Result<GraphFact, FactError> {
    if bytes.len() > GRAPH_FACT_MAX_BYTES {
        return Err(FactError::TooLarge { len: bytes.len() });
    }
    let fact: GraphFact = serde_json::from_slice(bytes).map_err(|error| FactError::Decode {
        detail: error.to_string(),
    })?;
    fact.check()?;
    Ok(fact)
}

/// Encode a checked fact as compact JSON within [`GRAPH_FACT_MAX_BYTES`].
pub fn encode(fact: &GraphFact) -> Result<Vec<u8>, FactError> {
    fact.check()?;
    let bytes = serde_json::to_vec(fact).map_err(|error| FactError::Decode {
        detail: error.to_string(),
    })?;
    if bytes.len() > GRAPH_FACT_MAX_BYTES {
        return Err(FactError::TooLarge { len: bytes.len() });
    }
    Ok(bytes)
}

/// Decode one fact that must be in its canonical encoding: [`decode`], then
/// refuse it unless [`encode`] gives back exactly `bytes`. An owner writes
/// this encoding into the outbox, so one `fact_id` has one body.
pub fn decode_canonical(bytes: &[u8]) -> Result<GraphFact, FactError> {
    let fact = decode(bytes)?;
    if encode(&fact)? != bytes {
        return Err(FactError::NotCanonical);
    }
    Ok(fact)
}

/// A fact as the projector read it: the body, where it was read and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedFact {
    /// The body.
    pub fact: GraphFact,
    /// Where it was read.
    pub source: FactSource,
    /// When it was read, in UTC milliseconds.
    pub observed_at_unix_ms: u64,
}

impl ObservedFact {
    /// Read one outbox fact of a page from `store`: decode its body in the
    /// canonical encoding ([`decode_canonical`]) and refuse it unless the
    /// body's `fact_id` is the outbox fact's.
    pub fn from_outbox(
        outbox: &OutboxFact,
        store: &StoreIdentity,
        observed_at_unix_ms: u64,
    ) -> Result<ObservedFact, FactError> {
        let fact = decode_canonical(&outbox.body)?;
        if fact.fact_id != outbox.fact_id {
            return Err(FactError::OutboxFactId {
                outbox: outbox.fact_id.clone(),
                body: fact.fact_id,
            });
        }
        Ok(ObservedFact {
            fact,
            source: FactSource {
                store: store.clone(),
                cursor: outbox.cursor.clone(),
            },
            observed_at_unix_ms,
        })
    }
}
