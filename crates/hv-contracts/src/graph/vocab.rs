//! The closed GraphLake vocabulary: fact kinds, record families, node and
//! edge kinds, and the one table that maps each fact kind to its owner, its
//! required identities and the node and edge upserts it makes (SPEC-GL
//! "Typed fact contract and producer census"; L23, HV-47).
//!
//! Every name here is a closed enum with one frozen wire spelling. A fact
//! kind is spelled `<domain>.<record>.<transition>` in lower case, for example
//! `work.commission.admitted`; the service's principal, grant and membership
//! kinds have two segments (`principal.created`). [`FactKind::parse`] refuses
//! any other spelling, so an unrecognized kind cannot enter the core
//! namespace.
//!
//! [`FACT_KINDS`] is the vocabulary as data. Each row names:
//!
//! - the **owner lane** that emits and reviews the kind ([`OwnerLane`]);
//! - the **record family** of the subject, whose [`Authority`] is the store
//!   owner's namespace ([`RecordFamily::authority`]). One family,
//!   `feed.gap`, has no authority of its own: its subject is under the
//!   authority of the store that emits it (see "Feed gaps" below);
//! - the **sequence rule**: a mutable owner record carries its revision, an
//!   observation carries its occurrence ([`SequenceRule`]);
//! - the **effect**: whether the fact asserts its subject's current state or
//!   retires its relationships ([`FactEffect`]);
//! - the **required identities** ([`RequiredId`]): a fact missing one is
//!   quarantined, never guessed (`fact::GraphFact::validate`);
//! - the **node** the subject upserts, if any, and the **edges** the fact
//!   upserts, each with its endpoints as data ([`EdgeRule`]);
//! - the **payload shape** the fact must carry ([`PayloadShape`]);
//! - whether the name is **agreed** by its producer or still **proposed**
//!   ([`KindStatus`]). Reactor's names, throttle-platform's names other
//!   than `membership.removed`, and the projection-maintenance names are
//!   proposed;
//! - the **class**: domain evidence or projection maintenance
//!   ([`FactClass`]).
//!
//! **The finite trigger rule** (lock A11, L24; BEY-7700). Graph maintenance
//! runs on a finite trigger rule:
//!
//! - A projection run produces facts of its own: publication receipts,
//!   seal records and rebuild records. Those kinds are
//!   [`FactClass::ProjectionMaintenance`]. They are kept and projected like
//!   any other evidence, but they never schedule a projection.
//!   [`triggers_projection`] is the pure rule, true exactly for
//!   [`FactClass::Domain`] kinds.
//! - A projection run never commissions Work. A rebuild or a backfill is
//!   commissioned only by a person or by a Work schedule (a standing
//!   commission, A56). A gap backfill is a schedule, or one idempotent
//!   request per gap id.
//! - For a commission whose sealed TaskSpec carries
//!   `purpose: graph_maintenance` (a field the service adds), Work emits
//!   `work.graph_maintenance.admitted` and `.ended` in place of
//!   `work.commission.*`. Those two kinds are projection maintenance. The
//!   facts of the commission's subtree (its run attempts, tool attempts,
//!   jobs and model calls) stay [`FactClass::Domain`].
//!
//! A projection triggered by domain facts can therefore only produce facts
//! that trigger nothing, and the chain ends.
//!
//! **Feed gaps** (SPEC-GL "Post-commit exporter", conditions 5 and 6). A
//! store that cannot produce a fact for a source record, because the record
//! is gone, reports the loss as a fact of its own: `feed.gap.recorded`
//! ([`FactKind::FeedGapRecorded`]). It belongs to the feed contract, so its
//! owner is the GraphLake lane, and any exporter store emits it. Its subject
//! family is `feed.gap` ([`RecordFamily::FeedGap`]), and its subject's
//! authority is the emitting store's: SPEC-GL GL-03 makes a subject's
//! authority the owner of the store whose outbox carries the fact, and every
//! store may carry one. A fixed authority would claim one owner's lost
//! records for another (the projector's, `graph`) or tie the kind to one
//! owner. The payload names the families whose records were lost, each of
//! the subject's authority (`fact::FeedGapPayload`). The kind is domain
//! evidence: it changes coverage, so it triggers a publication. The
//! projector's journal never emits one, since it emits only projection
//! maintenance, so `feed.gap` admits every authority but `graph`
//! ([`RecordFamily::admits`]). Ordinary evaluation evidence
//! (`eval.run.recorded`, `eval.verdict.recorded`, `work.verdict.recorded`)
//! stays domain evidence, even though an evaluation also runs as Work. A
//! completeness seal declares the access domain it covers
//! ([`crate::graph::seal::ProjectionSeal`] `domain`; the
//! `graph.seal.recorded` payload).
//!
//! Vocabulary revision [`GRAPH_VOCAB_REVISION`] has no extension namespace.
//! The hook for one is [`EXTENSION_PREFIX`]: a later revision registers a
//! versioned namespace, its kinds and their validation before any producer
//! publishes one, and until then [`FactKind::parse`] refuses every kind
//! under the prefix with [`VocabError::ExtensionNotRegistered`].

use crate::model::{WireEnum, wire_enum};

/// The vocabulary revision every [`crate::graph::fact::GraphFact`] names in
/// `vocab`. A fact naming another revision is refused.
pub const GRAPH_VOCAB_REVISION: u32 = 1;

/// The prefix reserved for extension namespaces. No extension is registered
/// in vocabulary revision [`GRAPH_VOCAB_REVISION`].
pub const EXTENSION_PREFIX: &str = "x.";

/// Why a kind spelling was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VocabError {
    /// The spelling is not a kind of this vocabulary revision.
    #[error("graph vocabulary: unknown fact kind {0:?}")]
    UnknownKind(String),
    /// The spelling is under [`EXTENSION_PREFIX`], and no extension namespace
    /// is registered.
    #[error("graph vocabulary: extension kind {0:?} has no registered namespace")]
    ExtensionNotRegistered(String),
}

wire_enum! {
    /// The lane that emits a fact kind and reviews changes to it.
    pub enum OwnerLane {
        /// The Hypervibe service: Work, principals, grants and memberships
        /// (`hv_control`).
        Service = "service",
        /// Throttle's runtime: inference calls, refusals, usage and money
        /// holds (`hv_inference`). Its producer is not wired yet:
        /// hv-inference has no outbox and no incarnation, so no seal can
        /// claim Throttle coverage until it has both. Its cursor will be its
        /// commit order (`ingest_xid8`), not the per-organization
        /// `fact_seq`.
        ThrottleRuntime = "throttle-runtime",
        /// throttle-platform: device connections, session bindings,
        /// invitations and membership removal, written through the service
        /// store's outbox by throttle-platform's own code.
        ThrottlePlatform = "throttle-platform",
        /// Rocket!: the session-journal outbox.
        Rocket = "rocket",
        /// Reactor: builds, artifacts, evaluation runs, verdicts and resource
        /// generations.
        Reactor = "reactor",
        /// Lanes: the host outbox.
        Lanes = "lanes",
        /// The GraphLake lane: the projector's publication journal, and the
        /// feed contract: any exporter store emits `feed.gap.recorded`.
        GraphLake = "graphlake",
        /// The retained-context store (CTX).
        Ctx = "ctx",
    }
}

wire_enum! {
    /// The authority namespace of a subject: the owner of the store whose
    /// outbox carries the fact (SPEC-GL GL-03). The store instance is the
    /// fact's `source.store_id`, not part of the authority.
    pub enum Authority {
        /// The service's stores: the control store, `hv_control`, and the
        /// retained-context store, `ctx`, which is a store of its own under
        /// the same writer (decision A63). A fact's `source.store_id` tells
        /// them apart.
        Service = "service",
        /// Throttle's inference store, `hv_inference` (not yet a producer).
        Throttle = "throttle",
        /// Rocket!'s session journal.
        Rocket = "rocket",
        /// Reactor's job, artifact and verdict stores.
        Reactor = "reactor",
        /// The Lanes host.
        Lanes = "lanes",
        /// The projector's publication journal: its publications, seals and
        /// rebuilds.
        Graph = "graph",
    }
}

wire_enum! {
    /// Whether a fact identifies a version of a mutable record or one
    /// occurrence of an observation.
    pub enum SequenceRule {
        /// The owner's committed revision of a mutable record.
        Revision = "revision",
        /// One occurrence: two equal observations are two facts, and a
        /// redelivered one is the same fact.
        Occurrence = "occurrence",
    }
}

wire_enum! {
    /// What a fact does to its subject's place in the graph.
    pub enum FactEffect {
        /// The fact asserts the subject's state at its revision or
        /// occurrence.
        Assert = "assert",
        /// The fact ends the subject's current relationships at its
        /// revision (a closed lane binding, a revoked grant). Nodes are never
        /// deleted: the history stays evidence.
        Retire = "retire",
    }
}

wire_enum! {
    /// Whether a kind's name is agreed by its producer or still proposed.
    /// Names freeze when this vocabulary merges; a proposed name may still be
    /// renamed by its producer in review.
    pub enum KindStatus {
        /// Agreed by the producing lane.
        Agreed = "agreed",
        /// Proposed by the GraphLake lane and not yet agreed.
        Proposed = "proposed",
    }
}

wire_enum! {
    /// Whether a kind is domain evidence or projection maintenance (lock
    /// A11, L24). Only domain kinds trigger a projection
    /// ([`triggers_projection`]).
    pub enum FactClass {
        /// Evidence of the owners' domains: work, principals, inference,
        /// sessions, lanes, builds and evaluations.
        Domain = "domain",
        /// Evidence of maintaining the projection itself: projector and
        /// rebuild records, seal and publication receipts, and the
        /// `work.graph_maintenance.*` records Work emits for a
        /// graph-maintenance commission. Kept, and never a trigger.
        ProjectionMaintenance = "projection_maintenance",
    }
}

/// The finite trigger rule (lock A11, L24): whether a fact of `kind` may
/// schedule a projection. True exactly for [`FactClass::Domain`] kinds; a
/// [`FactClass::ProjectionMaintenance`] fact is projected but never
/// schedules one, so maintenance cannot feed back on itself.
pub fn triggers_projection(kind: FactKind) -> bool {
    kind.row().class == FactClass::Domain
}

wire_enum! {
    /// The closed set of fact kinds of vocabulary revision
    /// [`GRAPH_VOCAB_REVISION`]. [`FACT_KINDS`] holds each kind's row.
    pub enum FactKind {
        /// Work admitted a commission.
        WorkCommissionAdmitted = "work.commission.admitted",
        /// A new commission revision, with a new id, revises an earlier one.
        WorkCommissionRevised = "work.commission.revised",
        /// A run attempt of a commission started.
        WorkRunAttemptStarted = "work.run_attempt.started",
        /// A run attempt ended.
        WorkRunAttemptEnded = "work.run_attempt.ended",
        /// A tool attempt was submitted to Work.
        WorkAttemptSubmitted = "work.attempt.submitted",
        /// An executor took a tool attempt.
        WorkAttemptTaken = "work.attempt.taken",
        /// A tool attempt settled.
        WorkAttemptSettled = "work.attempt.settled",
        /// Work recorded a model call of a run attempt.
        WorkInferenceRecorded = "work.inference.recorded",
        /// Work admitted a job for a run attempt.
        WorkJobAdmitted = "work.job.admitted",
        /// A run attempt proposed a candidate.
        WorkCandidateProposed = "work.candidate.proposed",
        /// Work recorded a verdict on a candidate.
        WorkVerdictRecorded = "work.verdict.recorded",
        /// Work recorded the receiver's disposition of a candidate.
        WorkDispositionRecorded = "work.disposition.recorded",
        /// A principal was created.
        PrincipalCreated = "principal.created",
        /// A principal was updated.
        PrincipalUpdated = "principal.updated",
        /// A grant was issued.
        GrantIssued = "grant.issued",
        /// A grant was revoked.
        GrantRevoked = "grant.revoked",
        /// A principal joined a team.
        MembershipAdded = "membership.added",
        /// A principal left a team (throttle-platform).
        MembershipRemoved = "membership.removed",
        /// A device connection was opened (proposed name).
        DeviceConnectionOpened = "device.connection.opened",
        /// A device connection was closed (proposed name).
        DeviceConnectionClosed = "device.connection.closed",
        /// A platform session was bound to a device connection (proposed
        /// name).
        DeviceSessionBindingBound = "device.session_binding.bound",
        /// A platform session's device binding ended (proposed name).
        DeviceSessionBindingUnbound = "device.session_binding.unbound",
        /// An invitation was revoked (proposed name).
        InvitationRevoked = "invitation.revoked",
        /// Throttle recorded a model call.
        InferenceCallRecorded = "inference.call.recorded",
        /// Throttle recorded one delivery attempt of a call, with its cost
        /// basis.
        InferenceAttemptRecorded = "inference.attempt.recorded",
        /// Throttle recorded a usage fact.
        InferenceUsageRecorded = "inference.usage.recorded",
        /// Throttle recorded a prompt-cache observation.
        InferenceCacheRecorded = "inference.cache.recorded",
        /// Throttle refused a request on the native route.
        InferenceRequestRefused = "inference.request.refused",
        /// Throttle placed a money hold.
        MoneyHoldPlaced = "money.hold.placed",
        /// A money hold settled.
        MoneyHoldSettled = "money.hold.settled",
        /// A money hold was released.
        MoneyHoldReleased = "money.hold.released",
        /// A turn opened.
        RocketTurnOpened = "rocket.turn.opened",
        /// A turn closed.
        RocketTurnClosed = "rocket.turn.closed",
        /// A turn referenced an opaque reasoning block, with its replay
        /// disposition.
        RocketReasoningReferenced = "rocket.reasoning.referenced",
        /// A sealed context snapshot was injected into a turn.
        RocketContextInjected = "rocket.context.injected",
        /// A session selected a profile.
        RocketProfileSelected = "rocket.profile.selected",
        /// Rocket! reported the replay of a turn.
        RocketReplayReported = "rocket.replay.reported",
        /// An attention item opened on a lane.
        LanesAttentionOpened = "lanes.attention.opened",
        /// An attention item closed.
        LanesAttentionClosed = "lanes.attention.closed",
        /// A workspace opened.
        LanesWorkspaceOpened = "lanes.workspace.opened",
        /// A workspace closed.
        LanesWorkspaceClosed = "lanes.workspace.closed",
        /// A lane opened.
        LanesLaneOpened = "lanes.lane.opened",
        /// A lane closed.
        LanesLaneClosed = "lanes.lane.closed",
        /// A lane joined a workspace.
        LanesLaneInWorkspaceOpened = "lanes.lane_in_workspace.opened",
        /// A lane left a workspace.
        LanesLaneInWorkspaceClosed = "lanes.lane_in_workspace.closed",
        /// A host started hosting a lane.
        LanesLaneHostedByOpened = "lanes.lane_hosted_by.opened",
        /// A host stopped hosting a lane.
        LanesLaneHostedByClosed = "lanes.lane_hosted_by.closed",
        /// A lane started running a session.
        LanesLaneRunsSessionOpened = "lanes.lane_runs_session.opened",
        /// A lane stopped running a session.
        LanesLaneRunsSessionClosed = "lanes.lane_runs_session.closed",
        /// A lane started tracking a job.
        LanesLaneJobOpened = "lanes.lane_job.opened",
        /// A lane stopped tracking a job.
        LanesLaneJobClosed = "lanes.lane_job.closed",
        /// Reactor admitted a job (proposed name).
        BuildJobAdmitted = "build.job.admitted",
        /// A job ended (proposed name).
        BuildJobEnded = "build.job.ended",
        /// A job produced an artifact (proposed name).
        BuildArtifactProduced = "build.artifact.produced",
        /// Reactor recorded an evaluation run (proposed name).
        EvalRunRecorded = "eval.run.recorded",
        /// Reactor recorded a verdict (proposed name).
        EvalVerdictRecorded = "eval.verdict.recorded",
        /// Reactor observed a resource generation (proposed name).
        ResourceGenerationObserved = "resource.generation.observed",
        /// The projector published a provider partition (projection
        /// maintenance; proposed name).
        GraphProjectionPublished = "graph.projection.published",
        /// The projector recorded a completeness seal (projection
        /// maintenance; proposed name).
        GraphSealRecorded = "graph.seal.recorded",
        /// A graph rebuild started (projection maintenance; proposed name).
        GraphRebuildStarted = "graph.rebuild.started",
        /// A graph rebuild completed (projection maintenance; proposed
        /// name).
        GraphRebuildCompleted = "graph.rebuild.completed",
        /// Work admitted a commission whose sealed TaskSpec carries
        /// `purpose: graph_maintenance`, in place of
        /// `work.commission.admitted` (projection maintenance; proposed
        /// name).
        WorkGraphMaintenanceAdmitted = "work.graph_maintenance.admitted",
        /// A graph-maintenance job ended (projection maintenance; proposed
        /// name).
        WorkGraphMaintenanceEnded = "work.graph_maintenance.ended",
        /// CTX retained an immutable context item revision.
        CtxItemRetained = "ctx.item.retained",
        /// CTX recorded a span of a context item revision.
        CtxSpanRecorded = "ctx.span.recorded",
        /// CTX sealed a context snapshot.
        CtxSnapshotSealed = "ctx.snapshot.sealed",
        /// CTX compiled a view over a snapshot.
        CtxViewCompiled = "ctx.view.compiled",
        /// CTX answered a recall request.
        CtxRecallAnswered = "ctx.recall.answered",
        /// A store reported that source records of some of its families are
        /// gone: the feed contract's gap, emitted by any exporter store.
        FeedGapRecorded = "feed.gap.recorded",
    }
}

impl FactKind {
    /// Parse a kind spelling. Unknown spellings are refused; nothing is
    /// mapped to a nearest kind.
    pub fn parse(text: &str) -> Result<FactKind, VocabError> {
        if let Some(kind) = FactKind::from_wire(text) {
            return Ok(kind);
        }
        if text.starts_with(EXTENSION_PREFIX) {
            Err(VocabError::ExtensionNotRegistered(text.to_owned()))
        } else {
            Err(VocabError::UnknownKind(text.to_owned()))
        }
    }

    /// The kind's class.
    pub fn class(self) -> FactClass {
        self.row().class
    }

    /// The kind's row of [`FACT_KINDS`].
    pub fn row(self) -> &'static FactKindRow {
        // FACT_KINDS lists every kind once, in `FactKind::ALL` order;
        // `tests/graph_vocab.rs` checks it.
        &FACT_KINDS[self as usize]
    }
}

wire_enum! {
    /// A record family: the second member of a subject's identity tuple
    /// (authority, family, owner-issued id). Some families are identity-only:
    /// no kind has them as its subject family, and they are reached as edge
    /// targets (`operation`, `team`, `profile`, `platform.session`,
    /// `rocket.session`, `lanes.host`, `build.executor`).
    pub enum RecordFamily {
        /// A Work commission.
        WorkCommission = "work.commission",
        /// A run attempt of a commission.
        WorkRunAttempt = "work.run_attempt",
        /// A tool attempt.
        WorkAttempt = "work.attempt",
        /// Work's record of a run attempt's model call.
        WorkInference = "work.inference",
        /// Work's admission of a job for a run attempt.
        WorkJob = "work.job",
        /// A proposed candidate.
        WorkCandidate = "work.candidate",
        /// A verdict Work recorded.
        WorkVerdict = "work.verdict",
        /// A receiver's disposition.
        WorkDisposition = "work.disposition",
        /// A logical operation (identity-only).
        Operation = "operation",
        /// A principal.
        Principal = "principal",
        /// A grant.
        Grant = "grant",
        /// A team membership.
        Membership = "membership",
        /// A team (identity-only).
        Team = "team",
        /// A profile version (identity-only).
        Profile = "profile",
        /// A device connection.
        DeviceConnection = "device.connection",
        /// A platform session's device binding.
        DeviceSessionBinding = "device.session_binding",
        /// A platform session (identity-only).
        PlatformSession = "platform.session",
        /// An invitation.
        Invitation = "invitation",
        /// A model call, keyed by Throttle's request id.
        InferenceCall = "inference.call",
        /// One delivery attempt of a model call.
        InferenceAttempt = "inference.attempt",
        /// A usage fact.
        InferenceUsage = "inference.usage",
        /// A prompt-cache observation.
        InferenceCache = "inference.cache",
        /// A money hold.
        MoneyHold = "money.hold",
        /// A Rocket! session (identity-only).
        RocketSession = "rocket.session",
        /// A turn.
        RocketTurn = "rocket.turn",
        /// An opaque reasoning reference.
        RocketReasoning = "rocket.reasoning",
        /// A sealed context snapshot manifest.
        CtxSnapshot = "ctx.snapshot",
        /// A context injection receipt.
        RocketContextInjection = "rocket.context_injection",
        /// A retained context item revision.
        CtxItemRevision = "ctx.item_revision",
        /// A span of a retained context item revision.
        CtxSpan = "ctx.span",
        /// A compiled view over a context snapshot.
        CtxView = "ctx.view",
        /// A recall receipt.
        CtxRecall = "ctx.recall",
        /// A profile selection.
        RocketProfileSelection = "rocket.profile_selection",
        /// A replay report.
        RocketReplay = "rocket.replay",
        /// An attention item.
        LanesAttention = "lanes.attention",
        /// A workspace.
        LanesWorkspace = "lanes.workspace",
        /// A lane.
        LanesLane = "lanes.lane",
        /// A lane host (identity-only).
        LanesHost = "lanes.host",
        /// A lane's workspace membership.
        LanesLaneInWorkspace = "lanes.lane_in_workspace",
        /// A lane's host binding.
        LanesLaneHostedBy = "lanes.lane_hosted_by",
        /// A lane's session binding.
        LanesLaneRunsSession = "lanes.lane_runs_session",
        /// A lane's job binding.
        LanesLaneJob = "lanes.lane_job",
        /// A Reactor job.
        BuildJob = "build.job",
        /// An executor (identity-only).
        BuildExecutor = "build.executor",
        /// A build artifact, keyed by its digest.
        BuildArtifact = "build.artifact",
        /// An evaluation run.
        EvalRun = "eval.run",
        /// A verdict Reactor recorded.
        EvalVerdict = "eval.verdict",
        /// A resource generation.
        ResourceGeneration = "resource.generation",
        /// A provider partition publication.
        GraphProjection = "graph.projection",
        /// A completeness seal.
        GraphSeal = "graph.seal",
        /// A graph rebuild.
        GraphRebuild = "graph.rebuild",
        /// A graph-maintenance job run as Work.
        WorkGraphMaintenance = "work.graph_maintenance",
        /// A gap a store reported in its own source records. It has no
        /// authority of its own: its subject is under the emitting store's
        /// authority ([`RecordFamily::admits`]). It is coverage only, with no
        /// node.
        FeedGap = "feed.gap",
    }
}

impl RecordFamily {
    /// The authority namespace of the family's records, or `None` for
    /// [`RecordFamily::FeedGap`], whose subject is under the authority of
    /// the store that emits it.
    pub fn authority(self) -> Option<Authority> {
        use RecordFamily as F;
        Some(match self {
            F::WorkCommission
            | F::WorkRunAttempt
            | F::WorkAttempt
            | F::WorkInference
            | F::WorkJob
            | F::WorkCandidate
            | F::WorkVerdict
            | F::WorkDisposition
            | F::Operation
            | F::Principal
            | F::Grant
            | F::Membership
            | F::Team
            | F::Profile
            | F::DeviceConnection
            | F::DeviceSessionBinding
            | F::PlatformSession
            | F::Invitation
            | F::CtxSnapshot
            | F::CtxItemRevision
            | F::CtxSpan
            | F::CtxView
            | F::CtxRecall
            | F::WorkGraphMaintenance => Authority::Service,
            F::InferenceCall
            | F::InferenceAttempt
            | F::InferenceUsage
            | F::InferenceCache
            | F::MoneyHold => Authority::Throttle,
            F::RocketSession
            | F::RocketTurn
            | F::RocketReasoning
            | F::RocketContextInjection
            | F::RocketProfileSelection
            | F::RocketReplay => Authority::Rocket,
            F::LanesAttention
            | F::LanesWorkspace
            | F::LanesLane
            | F::LanesHost
            | F::LanesLaneInWorkspace
            | F::LanesLaneHostedBy
            | F::LanesLaneRunsSession
            | F::LanesLaneJob => Authority::Lanes,
            F::BuildJob
            | F::BuildExecutor
            | F::BuildArtifact
            | F::EvalRun
            | F::EvalVerdict
            | F::ResourceGeneration => Authority::Reactor,
            F::GraphProjection | F::GraphSeal | F::GraphRebuild => Authority::Graph,
            F::FeedGap => return None,
        })
    }

    /// Whether a subject of this family may be under `authority`: the
    /// family's own authority, or, for [`RecordFamily::FeedGap`], the
    /// authority of any store but the projector's journal (`graph`), which
    /// emits only projection maintenance (lock A11).
    pub fn admits(self, authority: Authority) -> bool {
        match self.authority() {
            Some(own) => own == authority,
            None => authority != Authority::Graph,
        }
    }

    /// The node kind a record of this family is, or `None` for a
    /// relationship record, which upserts edges only.
    pub fn node(self) -> Option<NodeKind> {
        use NodeKind as N;
        use RecordFamily as F;
        Some(match self {
            F::WorkCommission => N::Commission,
            F::WorkRunAttempt => N::RunAttempt,
            F::WorkAttempt => N::Attempt,
            F::WorkCandidate => N::Candidate,
            F::WorkVerdict | F::EvalVerdict => N::Verdict,
            F::WorkDisposition => N::Disposition,
            F::Operation => N::Operation,
            F::Principal => N::Principal,
            F::Grant => N::Grant,
            F::Membership => N::Membership,
            F::Team => N::Team,
            F::Profile => N::Profile,
            F::DeviceConnection => N::DeviceConnection,
            F::PlatformSession => N::PlatformSession,
            F::Invitation => N::Invitation,
            F::InferenceCall => N::InferenceCall,
            F::InferenceAttempt => N::InferenceAttempt,
            F::InferenceUsage => N::Usage,
            F::InferenceCache => N::CacheObservation,
            F::MoneyHold => N::Hold,
            F::RocketSession => N::Session,
            F::RocketTurn => N::Turn,
            F::RocketReasoning => N::Reasoning,
            F::CtxSnapshot => N::ContextSnapshot,
            F::CtxItemRevision => N::ContextItemRevision,
            F::CtxSpan => N::ContextSpan,
            F::CtxView => N::ContextView,
            F::CtxRecall => N::RecallReceipt,
            F::RocketContextInjection => N::ContextInjection,
            F::RocketReplay => N::ReplayReport,
            F::LanesAttention => N::Attention,
            F::LanesWorkspace => N::Workspace,
            F::LanesLane => N::Lane,
            F::LanesHost => N::Host,
            F::BuildJob => N::Job,
            F::BuildExecutor => N::Executor,
            F::BuildArtifact => N::Artifact,
            F::EvalRun => N::EvalRun,
            F::ResourceGeneration => N::Resource,
            F::GraphProjection => N::ProjectionPublication,
            F::GraphSeal => N::Seal,
            F::GraphRebuild => N::Rebuild,
            F::WorkGraphMaintenance => N::MaintenanceJob,
            F::WorkInference
            | F::WorkJob
            | F::DeviceSessionBinding
            | F::RocketProfileSelection
            | F::LanesLaneInWorkspace
            | F::LanesLaneHostedBy
            | F::LanesLaneRunsSession
            | F::LanesLaneJob
            | F::FeedGap => return None,
        })
    }
}

wire_enum! {
    /// The closed set of node kinds.
    pub enum NodeKind {
        /// A commission.
        Commission = "commission",
        /// A run attempt.
        RunAttempt = "run_attempt",
        /// A tool attempt.
        Attempt = "attempt",
        /// A logical operation.
        Operation = "operation",
        /// A job.
        Job = "job",
        /// A candidate.
        Candidate = "candidate",
        /// A verdict.
        Verdict = "verdict",
        /// A receiver's disposition.
        Disposition = "disposition",
        /// A principal.
        Principal = "principal",
        /// A grant.
        Grant = "grant",
        /// A team membership.
        Membership = "membership",
        /// A team.
        Team = "team",
        /// A profile version.
        Profile = "profile",
        /// A device connection.
        DeviceConnection = "device_connection",
        /// A platform session.
        PlatformSession = "platform_session",
        /// An invitation.
        Invitation = "invitation",
        /// A model call.
        InferenceCall = "inference_call",
        /// A delivery attempt of a model call.
        InferenceAttempt = "inference_attempt",
        /// A usage fact.
        Usage = "usage",
        /// A prompt-cache observation.
        CacheObservation = "cache_observation",
        /// A money hold.
        Hold = "hold",
        /// A Rocket! session.
        Session = "session",
        /// A turn.
        Turn = "turn",
        /// An opaque reasoning reference.
        Reasoning = "reasoning",
        /// A sealed context snapshot.
        ContextSnapshot = "context_snapshot",
        /// A retained context item revision.
        ContextItemRevision = "context_item_revision",
        /// A span of a retained context item revision.
        ContextSpan = "context_span",
        /// A compiled context view.
        ContextView = "context_view",
        /// A recall receipt.
        RecallReceipt = "recall_receipt",
        /// A context injection.
        ContextInjection = "context_injection",
        /// A replay report.
        ReplayReport = "replay_report",
        /// An attention item.
        Attention = "attention",
        /// A workspace.
        Workspace = "workspace",
        /// A lane.
        Lane = "lane",
        /// A lane host.
        Host = "host",
        /// An executor.
        Executor = "executor",
        /// A build artifact.
        Artifact = "artifact",
        /// An evaluation run.
        EvalRun = "eval_run",
        /// A resource generation.
        Resource = "resource",
        /// A provider partition publication.
        ProjectionPublication = "projection_publication",
        /// A completeness seal.
        Seal = "seal",
        /// A graph rebuild.
        Rebuild = "rebuild",
        /// A graph-maintenance job.
        MaintenanceJob = "maintenance_job",
    }
}

wire_enum! {
    /// The closed set of edge kinds. Each has one source and one target
    /// node kind ([`EdgeKind::endpoints`]).
    pub enum EdgeKind {
        /// A commission was commissioned by a principal.
        CommissionedBy = "commissioned_by",
        /// A commission was commissioned by an operation.
        CommissionedAs = "commissioned_as",
        /// A commission revises an earlier one.
        Revises = "revises",
        /// A run attempt attempts a commission.
        Attempts = "attempts",
        /// A tool attempt is part of a run attempt.
        PartOf = "part_of",
        /// A tool attempt invokes an operation.
        Invokes = "invokes",
        /// A tool attempt was executed by an executor.
        ExecutedBy = "executed_by",
        /// A run attempt made a model call (an operation).
        MadeCall = "made_call",
        /// A candidate was produced by a run attempt.
        ProducedBy = "produced_by",
        /// A verdict verifies a candidate.
        Verifies = "verifies",
        /// A disposition decides a candidate.
        Decides = "decides",
        /// A disposition was decided by a principal.
        DecidedBy = "decided_by",
        /// A disposition is for a commission.
        DispositionFor = "disposition_for",
        /// A grant was issued by a principal.
        GrantedBy = "granted_by",
        /// A grant is for a principal.
        GrantedTo = "granted_to",
        /// A membership's member.
        Member = "member",
        /// A membership's team.
        OfTeam = "of_team",
        /// A device connection is owned by a principal.
        OwnedBy = "owned_by",
        /// A platform session is bound to a device connection.
        BoundTo = "bound_to",
        /// An invitation was revoked by a principal.
        RevokedBy = "revoked_by",
        /// A model call serves an operation.
        ForOperation = "for_operation",
        /// A model call is attributed to a principal.
        AttributedTo = "attributed_to",
        /// A model call was made in a session.
        CalledIn = "called_in",
        /// A model call is charged to a commission.
        ChargedTo = "charged_to",
        /// A delivery attempt belongs to a model call.
        AttemptOf = "attempt_of",
        /// A usage fact is usage of a model call.
        UsageOf = "usage_of",
        /// A cache observation was made on a model call.
        ObservedOn = "observed_on",
        /// A money hold reserves for an operation.
        ReservesFor = "reserves_for",
        /// A turn is in a session.
        InSession = "in_session",
        /// A reasoning reference was referenced in a turn.
        ReferencedIn = "referenced_in",
        /// A reasoning reference came from an operation's model call.
        ReasoningFrom = "reasoning_from",
        /// A context snapshot was sealed in a session.
        SealedIn = "sealed_in",
        /// A context injection injects a snapshot.
        Injects = "injects",
        /// A context injection was injected into a turn.
        InjectedInto = "injected_into",
        /// A revision was derived from a whole context item revision.
        DerivedFromRevision = "derived_from_revision",
        /// A revision was derived from a context span.
        DerivedFromSpan = "derived_from_span",
        /// A context item revision supersedes its previous revision.
        PreviousRevision = "previous_revision",
        /// A span belongs to a context item revision.
        SpanOf = "span_of",
        /// A snapshot includes a required context item revision.
        IncludesRequired = "includes_required",
        /// A snapshot includes an optional context item revision.
        IncludesOptional = "includes_optional",
        /// A view is compiled over a snapshot.
        ViewOf = "view_of",
        /// A view selects a context span.
        Selects = "selects",
        /// A recall receipt delivered a context span.
        Recalled = "recalled",
        /// A context injection came from a compiled view.
        InjectedFrom = "injected_from",
        /// A thread-start record uses a portable snapshot. Rocket! will attach
        /// this reserved edge when its thread-start kind enters the vocabulary.
        UsesSnapshot = "uses_snapshot",
        /// A session is governed by a profile.
        GovernedBy = "governed_by",
        /// A replay report is for a turn.
        ReportedFor = "reported_for",
        /// An attention item was raised by a lane.
        RaisedBy = "raised_by",
        /// A lane is in a workspace.
        InWorkspace = "in_workspace",
        /// A lane is hosted by a host.
        HostedBy = "hosted_by",
        /// A lane runs a session.
        RunsSession = "runs_session",
        /// A lane runs a job.
        RunsJob = "runs_job",
        /// A job was admitted for a run attempt: the one admission edge.
        /// Two emitters assert it: Work, as the admission authority
        /// (`work.job.admitted`), and Reactor, as the execution record
        /// (`build.job.admitted` and `.ended`). They assert the identical
        /// triple, which GraphLake deduplicates. If they disagree, the graph
        /// holds two triples: a surfaced conflict it never resolves.
        AdmittedFor = "admitted_for",
        /// A job ran on an executor.
        RanOn = "ran_on",
        /// An artifact was built by a job.
        BuiltBy = "built_by",
        /// An evaluation run evaluates a candidate.
        Evaluates = "evaluates",
        /// An evaluation run ran as a job.
        RanAs = "ran_as",
        /// A verdict came from an evaluation run.
        FromRun = "from_run",
        /// A resource generation is realized on an executor.
        RealizedOn = "realized_on",
        /// A seal covers a publication.
        Seals = "seals",
        /// A graph-maintenance job runs a rebuild.
        RunsRebuild = "runs_rebuild",
        /// A graph-maintenance job was commissioned by an operation.
        MaintenanceAs = "maintenance_as",
        /// A money hold is for a model call.
        HoldForRequest = "hold_for_request",
        /// A money hold is for one delivery attempt.
        HoldForAttempt = "hold_for_attempt",
    }
}

impl EdgeKind {
    /// The edge's source and target node kinds.
    pub fn endpoints(self) -> (NodeKind, NodeKind) {
        use EdgeKind as E;
        use NodeKind as N;
        match self {
            E::CommissionedBy => (N::Commission, N::Principal),
            E::CommissionedAs => (N::Commission, N::Operation),
            E::Revises => (N::Commission, N::Commission),
            E::Attempts => (N::RunAttempt, N::Commission),
            E::PartOf => (N::Attempt, N::RunAttempt),
            E::Invokes => (N::Attempt, N::Operation),
            E::ExecutedBy => (N::Attempt, N::Executor),
            E::MadeCall => (N::RunAttempt, N::Operation),
            E::ProducedBy => (N::Candidate, N::RunAttempt),
            E::Verifies => (N::Verdict, N::Candidate),
            E::Decides => (N::Disposition, N::Candidate),
            E::DecidedBy => (N::Disposition, N::Principal),
            E::DispositionFor => (N::Disposition, N::Commission),
            E::GrantedBy => (N::Grant, N::Principal),
            E::GrantedTo => (N::Grant, N::Principal),
            E::Member => (N::Membership, N::Principal),
            E::OfTeam => (N::Membership, N::Team),
            E::OwnedBy => (N::DeviceConnection, N::Principal),
            E::BoundTo => (N::PlatformSession, N::DeviceConnection),
            E::RevokedBy => (N::Invitation, N::Principal),
            E::ForOperation => (N::InferenceCall, N::Operation),
            E::AttributedTo => (N::InferenceCall, N::Principal),
            E::CalledIn => (N::InferenceCall, N::Session),
            E::ChargedTo => (N::InferenceCall, N::Commission),
            E::AttemptOf => (N::InferenceAttempt, N::InferenceCall),
            E::UsageOf => (N::Usage, N::InferenceCall),
            E::ObservedOn => (N::CacheObservation, N::InferenceCall),
            E::ReservesFor => (N::Hold, N::Operation),
            E::InSession => (N::Turn, N::Session),
            E::ReferencedIn => (N::Reasoning, N::Turn),
            E::ReasoningFrom => (N::Reasoning, N::Operation),
            E::SealedIn => (N::ContextSnapshot, N::Session),
            E::Injects => (N::ContextInjection, N::ContextSnapshot),
            E::InjectedInto => (N::ContextInjection, N::Turn),
            E::DerivedFromRevision => (N::ContextItemRevision, N::ContextItemRevision),
            E::DerivedFromSpan => (N::ContextItemRevision, N::ContextSpan),
            E::PreviousRevision => (N::ContextItemRevision, N::ContextItemRevision),
            E::SpanOf => (N::ContextSpan, N::ContextItemRevision),
            E::IncludesRequired | E::IncludesOptional => {
                (N::ContextSnapshot, N::ContextItemRevision)
            }
            E::ViewOf => (N::ContextView, N::ContextSnapshot),
            E::Selects => (N::ContextView, N::ContextSpan),
            E::Recalled => (N::RecallReceipt, N::ContextSpan),
            E::InjectedFrom => (N::ContextInjection, N::ContextView),
            E::UsesSnapshot => (N::Session, N::ContextSnapshot),
            E::GovernedBy => (N::Session, N::Profile),
            E::ReportedFor => (N::ReplayReport, N::Turn),
            E::RaisedBy => (N::Attention, N::Lane),
            E::InWorkspace => (N::Lane, N::Workspace),
            E::HostedBy => (N::Lane, N::Host),
            E::RunsSession => (N::Lane, N::Session),
            E::RunsJob => (N::Lane, N::Job),
            E::AdmittedFor => (N::Job, N::RunAttempt),
            E::RanOn => (N::Job, N::Executor),
            E::BuiltBy => (N::Artifact, N::Job),
            E::Evaluates => (N::EvalRun, N::Candidate),
            E::RanAs => (N::EvalRun, N::Job),
            E::FromRun => (N::Verdict, N::EvalRun),
            E::RealizedOn => (N::Resource, N::Executor),
            E::Seals => (N::Seal, N::ProjectionPublication),
            E::RunsRebuild => (N::MaintenanceJob, N::Rebuild),
            E::MaintenanceAs => (N::MaintenanceJob, N::Operation),
            E::HoldForRequest => (N::Hold, N::InferenceCall),
            E::HoldForAttempt => (N::Hold, N::InferenceAttempt),
        }
    }
}

wire_enum! {
    /// An identity a fact kind may require (the AR-3 identities). The first
    /// six, `turn` and `job` have a typed field in `fact::FactIds`; the rest have no
    /// hv-contracts type yet ("AR-3 home pending") and are carried as a
    /// `fact::PendingId` tagged with this home.
    pub enum RequiredId {
        /// The logical operation: [`crate::ident::OperationId`].
        OperationId = "operation_id",
        /// The run attempt: [`crate::ports::work::RunAttemptId`].
        RunAttempt = "run_attempt",
        /// The tool attempt: [`crate::ports::work::AttemptId`].
        Attempt = "attempt",
        /// The principal: [`crate::identity::PrincipalRef`].
        Principal = "principal",
        /// The Rocket! session:
        /// [`crate::ports::identity::NativeSessionId`].
        Session = "session",
        /// The model catalogue revision:
        /// [`crate::ports::inference::CatalogRevision`].
        CatalogRevision = "catalog_revision",
        /// The commission (CommissionId; AR-3 home pending, service).
        Commission = "commission",
        /// The turn: the engine's bounded [`crate::ident::Id`].
        Turn = "turn",
        /// The context snapshot (ManifestDigest; AR-3 home pending, CTX).
        ContextSnapshot = "context_snapshot",
        /// The profile (ProfileRef; AR-3 home pending, service registry).
        Profile = "profile",
        /// The lane (LaneIdentity; AR-3 home pending, Lanes).
        Lane = "lane",
        /// The workspace (AR-3 home pending, Lanes).
        Workspace = "workspace",
        /// The lane host (AR-3 home pending, Lanes).
        Host = "host",
        /// The executor (ExecutorId; AR-3 home pending, Reactor).
        Executor = "executor",
        /// Throttle's request id (AR-3 home pending, throttle-runtime).
        Request = "request",
        /// The job: [`crate::build::job::JobId`].
        Job = "job",
        /// The platform session of a device binding (AR-3 home pending,
        /// throttle-platform).
        PlatformSession = "platform_session",
        /// A retained context item revision (AR-3 home pending, CTX).
        ContextItemRevision = "context_item_revision",
        /// A retained context span (AR-3 home pending, CTX).
        ContextSpan = "context_span",
        /// A compiled context view (AR-3 home pending, CTX).
        ContextView = "context_view",
        /// A recall receipt (AR-3 home pending, CTX).
        RecallReceipt = "recall_receipt",
        /// The content-free access-scope class (AR-3 home pending, CTX).
        AccessScope = "access_scope",
    }
}

impl RequiredId {
    /// Whether this identity has no hv-contracts type yet and travels as a
    /// pending id.
    pub fn is_pending_home(self) -> bool {
        !matches!(
            self,
            RequiredId::OperationId
                | RequiredId::RunAttempt
                | RequiredId::Attempt
                | RequiredId::Principal
                | RequiredId::Session
                | RequiredId::CatalogRevision
                | RequiredId::Turn
                | RequiredId::Job
        )
    }

    /// The record family this identity names, or `None` for a key that is
    /// not a node (the catalogue revision).
    pub fn family(self) -> Option<RecordFamily> {
        use RecordFamily as F;
        use RequiredId as R;
        Some(match self {
            R::OperationId => F::Operation,
            R::RunAttempt => F::WorkRunAttempt,
            R::Attempt => F::WorkAttempt,
            R::Principal => F::Principal,
            R::Session => F::RocketSession,
            R::Commission => F::WorkCommission,
            R::Turn => F::RocketTurn,
            R::ContextSnapshot => F::CtxSnapshot,
            R::ContextItemRevision => F::CtxItemRevision,
            R::ContextSpan => F::CtxSpan,
            R::ContextView => F::CtxView,
            R::RecallReceipt => F::CtxRecall,
            R::Profile => F::Profile,
            R::Lane => F::LanesLane,
            R::Workspace => F::LanesWorkspace,
            R::Host => F::LanesHost,
            R::Executor => F::BuildExecutor,
            R::Request => F::InferenceCall,
            R::Job => F::BuildJob,
            R::PlatformSession => F::PlatformSession,
            R::CatalogRevision | R::AccessScope => return None,
        })
    }

    /// The node kind this identity names, if any.
    pub fn node(self) -> Option<NodeKind> {
        self.family().and_then(RecordFamily::node)
    }
}

impl RecordFamily {
    /// The identity whose records this family holds: the one
    /// [`RequiredId`] whose [`RequiredId::family`] is this family, or `None`
    /// for a family no identity names. Each family is named by at most one
    /// identity, so this is the inverse of [`RequiredId::family`]. A record
    /// of the family is keyed by that identity's canonical spelling
    /// (`crate::graph::spelling`): the subject id of its facts, and the
    /// target id of every edge that reaches it through the identity.
    pub fn keyed_by(self) -> Option<RequiredId> {
        RequiredId::ALL
            .iter()
            .copied()
            .find(|id| id.family() == Some(self))
    }
}

wire_enum! {
    /// The payload shape a fact kind carries
    /// (`fact::FactPayload::shape`).
    pub enum PayloadShape {
        /// No payload: the identities and refs say everything.
        None = "none",
        /// A commission.
        Commission = "commission",
        /// A run attempt.
        RunAttempt = "run_attempt",
        /// A tool attempt.
        WorkAttempt = "work_attempt",
        /// Work's admission of a job.
        WorkJob = "work_job",
        /// A candidate.
        Candidate = "candidate",
        /// A verdict.
        Verdict = "verdict",
        /// A disposition.
        Disposition = "disposition",
        /// A grant.
        Grant = "grant",
        /// A membership.
        Membership = "membership",
        /// A model call.
        InferenceCall = "inference_call",
        /// A delivery attempt.
        InferenceAttempt = "inference_attempt",
        /// A usage fact.
        InferenceUsage = "inference_usage",
        /// A cache observation.
        InferenceCache = "inference_cache",
        /// A money hold.
        MoneyHold = "money_hold",
        /// A reasoning reference.
        Reasoning = "reasoning",
        /// A context snapshot.
        ContextSnapshot = "context_snapshot",
        /// A context item revision.
        ContextItemRevision = "context_item_revision",
        /// A context span.
        ContextSpan = "context_span",
        /// A context view.
        ContextView = "context_view",
        /// A recall receipt.
        RecallReceipt = "recall_receipt",
        /// A context injection.
        ContextInjection = "context_injection",
        /// A profile selection.
        ProfileSelection = "profile_selection",
        /// A replay report.
        ReplayReport = "replay_report",
        /// An attention item.
        Attention = "attention",
        /// A Reactor job.
        BuildJob = "build_job",
        /// A build artifact.
        Artifact = "artifact",
        /// An evaluation run.
        EvalRun = "eval_run",
        /// A resource generation.
        ResourceGeneration = "resource_generation",
        /// A refused request.
        RequestRefused = "request_refused",
        /// A provider partition publication.
        Publication = "publication",
        /// A completeness seal record.
        SealRecord = "seal_record",
        /// A graph rebuild.
        Rebuild = "rebuild",
        /// A graph-maintenance job.
        MaintenanceJob = "maintenance_job",
        /// A feed gap.
        FeedGap = "feed_gap",
    }
}

/// Where an edge endpoint's identity comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// The fact's subject.
    Subject,
    /// One of the fact's identities.
    Id(RequiredId),
    /// A typed ref of the fact carrying this edge kind. Only a target may
    /// come from a ref.
    Ref,
}

/// One edge a fact kind upserts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeRule {
    /// The edge kind.
    pub edge: EdgeKind,
    /// Where the source's identity comes from.
    pub from: Endpoint,
    /// Where the target's identity comes from.
    pub to: Endpoint,
    /// Whether the edge must be present. A required edge from an identity
    /// needs that identity in the row's `required`; a required edge to a
    /// ref needs at least one ref of the edge kind.
    pub required: bool,
}

/// One fact kind's row of [`FACT_KINDS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactKindRow {
    /// The kind.
    pub kind: FactKind,
    /// The lane that emits it and reviews changes to it.
    pub owner: OwnerLane,
    /// The subject's record family; its authority is
    /// [`RecordFamily::authority`].
    pub family: RecordFamily,
    /// Revision or occurrence.
    pub sequence: SequenceRule,
    /// Assert or retire.
    pub effect: FactEffect,
    /// The identities a fact of this kind must carry.
    pub required: &'static [RequiredId],
    /// The node the subject upserts: the family's node, or `None` for a
    /// relationship record (which has edges) or a feed gap (coverage only,
    /// with no edges).
    pub node: Option<NodeKind>,
    /// The edges the fact upserts.
    pub edges: &'static [EdgeRule],
    /// The payload shape.
    pub payload: PayloadShape,
    /// Whether the name is agreed or proposed.
    pub status: KindStatus,
    /// Domain evidence or projection maintenance.
    pub class: FactClass,
}

impl FactKindRow {
    /// The authority of the kind's subject: its family's, or `None` for a
    /// family with no authority of its own ([`RecordFamily::admits`]).
    pub fn authority(&self) -> Option<Authority> {
        self.family.authority()
    }

    /// The identity the kind's subject is keyed by: the
    /// [`RecordFamily::keyed_by`] of its family. When a fact carries that
    /// identity, its subject id is the identity's canonical spelling
    /// (`crate::graph::spelling`), so an edge that reaches the subject
    /// through the identity meets the node the subject upserts.
    pub fn subject_key(&self) -> Option<RequiredId> {
        self.family.keyed_by()
    }
}

const fn edge(edge: EdgeKind, from: Endpoint, to: Endpoint, required: bool) -> EdgeRule {
    EdgeRule {
        edge,
        from,
        to,
        required,
    }
}

#[allow(clippy::too_many_arguments)]
const fn row(
    kind: FactKind,
    owner: OwnerLane,
    family: RecordFamily,
    sequence: SequenceRule,
    effect: FactEffect,
    required: &'static [RequiredId],
    node: Option<NodeKind>,
    edges: &'static [EdgeRule],
    payload: PayloadShape,
    status: KindStatus,
) -> FactKindRow {
    FactKindRow {
        kind,
        owner,
        family,
        sequence,
        effect,
        required,
        node,
        edges,
        payload,
        status,
        class: FactClass::Domain,
    }
}

/// `row` as a projection-maintenance kind.
const fn maintenance(row: FactKindRow) -> FactKindRow {
    FactKindRow {
        class: FactClass::ProjectionMaintenance,
        ..row
    }
}

use Endpoint::{Id as ById, Ref as ByRef, Subject as BySubject};
use FactEffect::{Assert, Retire};
use KindStatus::{Agreed, Proposed};
use SequenceRule::{Occurrence, Revision};

const COMMISSION_REQUIRED: &[RequiredId] = &[RequiredId::OperationId, RequiredId::Principal];
const COMMISSION_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::CommissionedBy,
        BySubject,
        ById(RequiredId::Principal),
        true,
    ),
    edge(
        EdgeKind::CommissionedAs,
        BySubject,
        ById(RequiredId::OperationId),
        true,
    ),
];
const COMMISSION_REVISED_EDGES: &[EdgeRule] = &[
    edge(EdgeKind::Revises, BySubject, ByRef, true),
    edge(
        EdgeKind::CommissionedBy,
        BySubject,
        ById(RequiredId::Principal),
        true,
    ),
    edge(
        EdgeKind::CommissionedAs,
        BySubject,
        ById(RequiredId::OperationId),
        true,
    ),
];
const RUN_ATTEMPT_REQUIRED: &[RequiredId] = &[RequiredId::Commission, RequiredId::OperationId];
const RUN_ATTEMPT_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::Attempts,
    BySubject,
    ById(RequiredId::Commission),
    true,
)];
const ATTEMPT_REQUIRED: &[RequiredId] = &[RequiredId::OperationId];
const ATTEMPT_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::Invokes,
        BySubject,
        ById(RequiredId::OperationId),
        true,
    ),
    edge(
        EdgeKind::PartOf,
        BySubject,
        ById(RequiredId::RunAttempt),
        false,
    ),
];
const ATTEMPT_TAKEN_REQUIRED: &[RequiredId] = &[RequiredId::OperationId, RequiredId::Executor];
const ATTEMPT_TAKEN_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::Invokes,
        BySubject,
        ById(RequiredId::OperationId),
        true,
    ),
    edge(
        EdgeKind::PartOf,
        BySubject,
        ById(RequiredId::RunAttempt),
        false,
    ),
    edge(
        EdgeKind::ExecutedBy,
        BySubject,
        ById(RequiredId::Executor),
        true,
    ),
];
const PRINCIPAL_ONLY: &[RequiredId] = &[RequiredId::Principal];
const GRANT_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::GrantedBy,
        BySubject,
        ById(RequiredId::Principal),
        true,
    ),
    edge(EdgeKind::GrantedTo, BySubject, ByRef, false),
];
const MEMBERSHIP_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::Member,
        BySubject,
        ById(RequiredId::Principal),
        true,
    ),
    edge(EdgeKind::OfTeam, BySubject, ByRef, true),
];
const DEVICE_CONNECTION_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::OwnedBy,
    BySubject,
    ById(RequiredId::Principal),
    true,
)];
const SESSION_BINDING_REQUIRED: &[RequiredId] = &[RequiredId::PlatformSession];
const SESSION_BINDING_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::BoundTo,
    ById(RequiredId::PlatformSession),
    ByRef,
    true,
)];
// A hold's only required identity is the hold itself (its subject): the
// legacy sweep has no request and no attempt.
const HOLD_REQUIRED: &[RequiredId] = &[];
const HOLD_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::ReservesFor,
        BySubject,
        ById(RequiredId::OperationId),
        false,
    ),
    edge(
        EdgeKind::HoldForRequest,
        BySubject,
        ById(RequiredId::Request),
        false,
    ),
    edge(EdgeKind::HoldForAttempt, BySubject, ByRef, false),
];
const REQUEST_ONLY: &[RequiredId] = &[RequiredId::Request];
const INFERENCE_REQUEST_REFUSED_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::ForOperation,
        BySubject,
        ById(RequiredId::OperationId),
        false,
    ),
    edge(
        EdgeKind::AttributedTo,
        BySubject,
        ById(RequiredId::Principal),
        false,
    ),
];
const SESSION_ONLY: &[RequiredId] = &[RequiredId::Session];
const TURN_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::InSession,
    BySubject,
    ById(RequiredId::Session),
    true,
)];
const SESSION_TURN: &[RequiredId] = &[RequiredId::Session, RequiredId::Turn];
const ATTENTION_REQUIRED: &[RequiredId] = &[RequiredId::Lane];
const ATTENTION_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::RaisedBy,
    BySubject,
    ById(RequiredId::Lane),
    true,
)];
const NONE_REQUIRED: &[RequiredId] = &[];
const NO_EDGES: &[EdgeRule] = &[];
const LANE_IN_WORKSPACE_REQUIRED: &[RequiredId] = &[RequiredId::Lane, RequiredId::Workspace];
const LANE_IN_WORKSPACE_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::InWorkspace,
    ById(RequiredId::Lane),
    ById(RequiredId::Workspace),
    true,
)];
const LANE_HOSTED_BY_REQUIRED: &[RequiredId] = &[RequiredId::Lane, RequiredId::Host];
const LANE_HOSTED_BY_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::HostedBy,
    ById(RequiredId::Lane),
    ById(RequiredId::Host),
    true,
)];
const LANE_RUNS_SESSION_REQUIRED: &[RequiredId] = &[RequiredId::Lane, RequiredId::Session];
const LANE_RUNS_SESSION_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::RunsSession,
    ById(RequiredId::Lane),
    ById(RequiredId::Session),
    true,
)];
const LANE_JOB_REQUIRED: &[RequiredId] = &[RequiredId::Lane, RequiredId::Job];
const LANE_JOB_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::RunsJob,
    ById(RequiredId::Lane),
    ById(RequiredId::Job),
    true,
)];
const BUILD_JOB_ADMITTED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::AdmittedFor,
    BySubject,
    ById(RequiredId::RunAttempt),
    false,
)];
const BUILD_JOB_ENDED_REQUIRED: &[RequiredId] = &[RequiredId::Executor];
const BUILD_JOB_ENDED_EDGES: &[EdgeRule] = &[
    edge(EdgeKind::RanOn, BySubject, ById(RequiredId::Executor), true),
    edge(
        EdgeKind::AdmittedFor,
        BySubject,
        ById(RequiredId::RunAttempt),
        false,
    ),
];
const JOB_ONLY: &[RequiredId] = &[RequiredId::Job];
const OPERATION_ONLY: &[RequiredId] = &[RequiredId::OperationId];
const GRAPH_SEAL_RECORDED_EDGES: &[EdgeRule] = &[edge(EdgeKind::Seals, BySubject, ByRef, false)];
const GRAPH_MAINTENANCE_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::MaintenanceAs,
        BySubject,
        ById(RequiredId::OperationId),
        true,
    ),
    edge(EdgeKind::RunsRebuild, BySubject, ByRef, false),
];
const WORK_INFERENCE_RECORDED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::MadeCall,
    ById(RequiredId::RunAttempt),
    ById(RequiredId::OperationId),
    true,
)];
const WORK_JOB_ADMITTED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::AdmittedFor,
    ById(RequiredId::Job),
    ById(RequiredId::RunAttempt),
    true,
)];
const WORK_CANDIDATE_PROPOSED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::ProducedBy,
    BySubject,
    ById(RequiredId::RunAttempt),
    true,
)];
const WORK_VERDICT_RECORDED_EDGES: &[EdgeRule] =
    &[edge(EdgeKind::Verifies, BySubject, ByRef, true)];
const WORK_DISPOSITION_RECORDED_EDGES: &[EdgeRule] = &[
    edge(EdgeKind::Decides, BySubject, ByRef, true),
    edge(
        EdgeKind::DecidedBy,
        BySubject,
        ById(RequiredId::Principal),
        true,
    ),
    edge(
        EdgeKind::DispositionFor,
        BySubject,
        ById(RequiredId::Commission),
        true,
    ),
];
const INVITATION_REVOKED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::RevokedBy,
    BySubject,
    ById(RequiredId::Principal),
    true,
)];
const INFERENCE_CALL_RECORDED_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::ForOperation,
        BySubject,
        ById(RequiredId::OperationId),
        false,
    ),
    edge(
        EdgeKind::AttributedTo,
        BySubject,
        ById(RequiredId::Principal),
        false,
    ),
    edge(
        EdgeKind::CalledIn,
        BySubject,
        ById(RequiredId::Session),
        false,
    ),
    edge(
        EdgeKind::ChargedTo,
        BySubject,
        ById(RequiredId::Commission),
        false,
    ),
];
const INFERENCE_ATTEMPT_RECORDED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::AttemptOf,
    BySubject,
    ById(RequiredId::Request),
    true,
)];
const INFERENCE_USAGE_RECORDED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::UsageOf,
    BySubject,
    ById(RequiredId::Request),
    true,
)];
const INFERENCE_CACHE_RECORDED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::ObservedOn,
    BySubject,
    ById(RequiredId::Request),
    true,
)];
const ROCKET_REASONING_REFERENCED_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::ReferencedIn,
        BySubject,
        ById(RequiredId::Turn),
        true,
    ),
    edge(
        EdgeKind::ReasoningFrom,
        BySubject,
        ById(RequiredId::OperationId),
        false,
    ),
];
const ROCKET_CONTEXT_INJECTED_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::Injects,
        BySubject,
        ById(RequiredId::ContextSnapshot),
        true,
    ),
    edge(
        EdgeKind::InjectedInto,
        BySubject,
        ById(RequiredId::Turn),
        true,
    ),
    edge(EdgeKind::InjectedFrom, BySubject, ByRef, false),
];
const CTX_REQUIRED_ITEM: &[RequiredId] = &[
    RequiredId::Workspace,
    RequiredId::ContextItemRevision,
    RequiredId::AccessScope,
];
const CTX_REQUIRED_SPAN: &[RequiredId] = &[
    RequiredId::Workspace,
    RequiredId::ContextSpan,
    RequiredId::ContextItemRevision,
    RequiredId::AccessScope,
];
const CTX_REQUIRED_SNAPSHOT: &[RequiredId] = &[
    RequiredId::Workspace,
    RequiredId::ContextSnapshot,
    RequiredId::AccessScope,
];
const CTX_REQUIRED_VIEW: &[RequiredId] = &[
    RequiredId::Workspace,
    RequiredId::ContextView,
    RequiredId::ContextSnapshot,
    RequiredId::AccessScope,
];
const CTX_REQUIRED_RECALL: &[RequiredId] = &[
    RequiredId::Workspace,
    RequiredId::RecallReceipt,
    RequiredId::AccessScope,
];
const CTX_ITEM_RETAINED_EDGES: &[EdgeRule] = &[
    edge(EdgeKind::PreviousRevision, BySubject, ByRef, false),
    edge(EdgeKind::DerivedFromRevision, BySubject, ByRef, false),
    edge(EdgeKind::DerivedFromSpan, BySubject, ByRef, false),
];
const CTX_SPAN_RECORDED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::SpanOf,
    BySubject,
    ById(RequiredId::ContextItemRevision),
    true,
)];
const CTX_SNAPSHOT_SEALED_EDGES: &[EdgeRule] = &[
    edge(EdgeKind::IncludesRequired, BySubject, ByRef, true),
    edge(EdgeKind::IncludesOptional, BySubject, ByRef, false),
    edge(
        EdgeKind::SealedIn,
        BySubject,
        ById(RequiredId::Session),
        false,
    ),
];
const CTX_VIEW_COMPILED_EDGES: &[EdgeRule] = &[
    edge(
        EdgeKind::ViewOf,
        BySubject,
        ById(RequiredId::ContextSnapshot),
        true,
    ),
    edge(EdgeKind::Selects, BySubject, ByRef, false),
];
const CTX_RECALL_ANSWERED_EDGES: &[EdgeRule] = &[edge(EdgeKind::Recalled, BySubject, ByRef, false)];
const ROCKET_PROFILE_SELECTED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::GovernedBy,
    ById(RequiredId::Session),
    ById(RequiredId::Profile),
    true,
)];
const ROCKET_REPLAY_REPORTED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::ReportedFor,
    BySubject,
    ById(RequiredId::Turn),
    true,
)];
const BUILD_ARTEFACT_PRODUCED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::BuiltBy,
    BySubject,
    ById(RequiredId::Job),
    true,
)];
const EVAL_RUN_RECORDED_EDGES: &[EdgeRule] = &[
    edge(EdgeKind::Evaluates, BySubject, ByRef, true),
    edge(EdgeKind::RanAs, BySubject, ById(RequiredId::Job), true),
];
const EVAL_VERDICT_RECORDED_EDGES: &[EdgeRule] = &[
    edge(EdgeKind::Verifies, BySubject, ByRef, true),
    edge(EdgeKind::FromRun, BySubject, ByRef, true),
];
const RESOURCE_GENERATION_OBSERVED_EDGES: &[EdgeRule] = &[edge(
    EdgeKind::RealizedOn,
    BySubject,
    ById(RequiredId::Executor),
    false,
)];

/// The vocabulary as data: one row per [`FactKind`], in `FactKind::ALL`
/// order.
pub static FACT_KINDS: &[FactKindRow] = &[
    // ---------------------------------------------------------- service
    row(
        FactKind::WorkCommissionAdmitted,
        OwnerLane::Service,
        RecordFamily::WorkCommission,
        Revision,
        Assert,
        COMMISSION_REQUIRED,
        Some(NodeKind::Commission),
        COMMISSION_EDGES,
        PayloadShape::Commission,
        Agreed,
    ),
    row(
        FactKind::WorkCommissionRevised,
        OwnerLane::Service,
        RecordFamily::WorkCommission,
        Revision,
        Assert,
        COMMISSION_REQUIRED,
        Some(NodeKind::Commission),
        COMMISSION_REVISED_EDGES,
        PayloadShape::Commission,
        Agreed,
    ),
    row(
        FactKind::WorkRunAttemptStarted,
        OwnerLane::Service,
        RecordFamily::WorkRunAttempt,
        Revision,
        Assert,
        RUN_ATTEMPT_REQUIRED,
        Some(NodeKind::RunAttempt),
        RUN_ATTEMPT_EDGES,
        PayloadShape::RunAttempt,
        Agreed,
    ),
    row(
        FactKind::WorkRunAttemptEnded,
        OwnerLane::Service,
        RecordFamily::WorkRunAttempt,
        Revision,
        Assert,
        RUN_ATTEMPT_REQUIRED,
        Some(NodeKind::RunAttempt),
        RUN_ATTEMPT_EDGES,
        PayloadShape::RunAttempt,
        Agreed,
    ),
    row(
        FactKind::WorkAttemptSubmitted,
        OwnerLane::Service,
        RecordFamily::WorkAttempt,
        Revision,
        Assert,
        ATTEMPT_REQUIRED,
        Some(NodeKind::Attempt),
        ATTEMPT_EDGES,
        PayloadShape::WorkAttempt,
        Agreed,
    ),
    row(
        FactKind::WorkAttemptTaken,
        OwnerLane::Service,
        RecordFamily::WorkAttempt,
        Revision,
        Assert,
        ATTEMPT_TAKEN_REQUIRED,
        Some(NodeKind::Attempt),
        ATTEMPT_TAKEN_EDGES,
        PayloadShape::WorkAttempt,
        Agreed,
    ),
    row(
        FactKind::WorkAttemptSettled,
        OwnerLane::Service,
        RecordFamily::WorkAttempt,
        Revision,
        Assert,
        ATTEMPT_REQUIRED,
        Some(NodeKind::Attempt),
        ATTEMPT_EDGES,
        PayloadShape::WorkAttempt,
        Agreed,
    ),
    row(
        FactKind::WorkInferenceRecorded,
        OwnerLane::Service,
        RecordFamily::WorkInference,
        Occurrence,
        Assert,
        &[RequiredId::RunAttempt, RequiredId::OperationId],
        None,
        WORK_INFERENCE_RECORDED_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::WorkJobAdmitted,
        OwnerLane::Service,
        RecordFamily::WorkJob,
        Occurrence,
        Assert,
        &[RequiredId::RunAttempt, RequiredId::Job],
        None,
        WORK_JOB_ADMITTED_EDGES,
        PayloadShape::WorkJob,
        Agreed,
    ),
    row(
        FactKind::WorkCandidateProposed,
        OwnerLane::Service,
        RecordFamily::WorkCandidate,
        Occurrence,
        Assert,
        &[RequiredId::RunAttempt],
        Some(NodeKind::Candidate),
        WORK_CANDIDATE_PROPOSED_EDGES,
        PayloadShape::Candidate,
        Agreed,
    ),
    row(
        FactKind::WorkVerdictRecorded,
        OwnerLane::Service,
        RecordFamily::WorkVerdict,
        Occurrence,
        Assert,
        PRINCIPAL_ONLY,
        Some(NodeKind::Verdict),
        WORK_VERDICT_RECORDED_EDGES,
        PayloadShape::Verdict,
        Agreed,
    ),
    row(
        FactKind::WorkDispositionRecorded,
        OwnerLane::Service,
        RecordFamily::WorkDisposition,
        Occurrence,
        Assert,
        &[RequiredId::Principal, RequiredId::Commission],
        Some(NodeKind::Disposition),
        WORK_DISPOSITION_RECORDED_EDGES,
        PayloadShape::Disposition,
        Agreed,
    ),
    row(
        FactKind::PrincipalCreated,
        OwnerLane::Service,
        RecordFamily::Principal,
        Revision,
        Assert,
        PRINCIPAL_ONLY,
        Some(NodeKind::Principal),
        NO_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::PrincipalUpdated,
        OwnerLane::Service,
        RecordFamily::Principal,
        Revision,
        Assert,
        PRINCIPAL_ONLY,
        Some(NodeKind::Principal),
        NO_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::GrantIssued,
        OwnerLane::Service,
        RecordFamily::Grant,
        Revision,
        Assert,
        PRINCIPAL_ONLY,
        Some(NodeKind::Grant),
        GRANT_EDGES,
        PayloadShape::Grant,
        Agreed,
    ),
    row(
        FactKind::GrantRevoked,
        OwnerLane::Service,
        RecordFamily::Grant,
        Revision,
        Retire,
        PRINCIPAL_ONLY,
        Some(NodeKind::Grant),
        GRANT_EDGES,
        PayloadShape::Grant,
        Agreed,
    ),
    row(
        FactKind::MembershipAdded,
        OwnerLane::Service,
        RecordFamily::Membership,
        Revision,
        Assert,
        PRINCIPAL_ONLY,
        Some(NodeKind::Membership),
        MEMBERSHIP_EDGES,
        PayloadShape::Membership,
        Agreed,
    ),
    // ------------------------------------------------ throttle-platform
    row(
        FactKind::MembershipRemoved,
        OwnerLane::ThrottlePlatform,
        RecordFamily::Membership,
        Revision,
        Retire,
        PRINCIPAL_ONLY,
        Some(NodeKind::Membership),
        MEMBERSHIP_EDGES,
        PayloadShape::Membership,
        Agreed,
    ),
    row(
        FactKind::DeviceConnectionOpened,
        OwnerLane::ThrottlePlatform,
        RecordFamily::DeviceConnection,
        Revision,
        Assert,
        PRINCIPAL_ONLY,
        Some(NodeKind::DeviceConnection),
        DEVICE_CONNECTION_EDGES,
        PayloadShape::None,
        Proposed,
    ),
    row(
        FactKind::DeviceConnectionClosed,
        OwnerLane::ThrottlePlatform,
        RecordFamily::DeviceConnection,
        Revision,
        Retire,
        PRINCIPAL_ONLY,
        Some(NodeKind::DeviceConnection),
        DEVICE_CONNECTION_EDGES,
        PayloadShape::None,
        Proposed,
    ),
    row(
        FactKind::DeviceSessionBindingBound,
        OwnerLane::ThrottlePlatform,
        RecordFamily::DeviceSessionBinding,
        Revision,
        Assert,
        SESSION_BINDING_REQUIRED,
        None,
        SESSION_BINDING_EDGES,
        PayloadShape::None,
        Proposed,
    ),
    row(
        FactKind::DeviceSessionBindingUnbound,
        OwnerLane::ThrottlePlatform,
        RecordFamily::DeviceSessionBinding,
        Revision,
        Retire,
        SESSION_BINDING_REQUIRED,
        None,
        SESSION_BINDING_EDGES,
        PayloadShape::None,
        Proposed,
    ),
    row(
        FactKind::InvitationRevoked,
        OwnerLane::ThrottlePlatform,
        RecordFamily::Invitation,
        Revision,
        Retire,
        PRINCIPAL_ONLY,
        Some(NodeKind::Invitation),
        INVITATION_REVOKED_EDGES,
        PayloadShape::None,
        Proposed,
    ),
    // ------------------------------------------------- throttle-runtime
    row(
        FactKind::InferenceCallRecorded,
        OwnerLane::ThrottleRuntime,
        RecordFamily::InferenceCall,
        Occurrence,
        Assert,
        REQUEST_ONLY,
        Some(NodeKind::InferenceCall),
        INFERENCE_CALL_RECORDED_EDGES,
        PayloadShape::InferenceCall,
        Agreed,
    ),
    row(
        FactKind::InferenceAttemptRecorded,
        OwnerLane::ThrottleRuntime,
        RecordFamily::InferenceAttempt,
        Occurrence,
        Assert,
        REQUEST_ONLY,
        Some(NodeKind::InferenceAttempt),
        INFERENCE_ATTEMPT_RECORDED_EDGES,
        PayloadShape::InferenceAttempt,
        Agreed,
    ),
    row(
        FactKind::InferenceUsageRecorded,
        OwnerLane::ThrottleRuntime,
        RecordFamily::InferenceUsage,
        Occurrence,
        Assert,
        REQUEST_ONLY,
        Some(NodeKind::Usage),
        INFERENCE_USAGE_RECORDED_EDGES,
        PayloadShape::InferenceUsage,
        Agreed,
    ),
    row(
        FactKind::InferenceCacheRecorded,
        OwnerLane::ThrottleRuntime,
        RecordFamily::InferenceCache,
        Occurrence,
        Assert,
        &[RequiredId::Request],
        Some(NodeKind::CacheObservation),
        INFERENCE_CACHE_RECORDED_EDGES,
        PayloadShape::InferenceCache,
        Agreed,
    ),
    row(
        FactKind::InferenceRequestRefused,
        OwnerLane::ThrottleRuntime,
        RecordFamily::InferenceCall,
        Occurrence,
        Assert,
        REQUEST_ONLY,
        Some(NodeKind::InferenceCall),
        INFERENCE_REQUEST_REFUSED_EDGES,
        PayloadShape::RequestRefused,
        Agreed,
    ),
    row(
        FactKind::MoneyHoldPlaced,
        OwnerLane::ThrottleRuntime,
        RecordFamily::MoneyHold,
        Revision,
        Assert,
        HOLD_REQUIRED,
        Some(NodeKind::Hold),
        HOLD_EDGES,
        PayloadShape::MoneyHold,
        Agreed,
    ),
    row(
        FactKind::MoneyHoldSettled,
        OwnerLane::ThrottleRuntime,
        RecordFamily::MoneyHold,
        Revision,
        Assert,
        HOLD_REQUIRED,
        Some(NodeKind::Hold),
        HOLD_EDGES,
        PayloadShape::MoneyHold,
        Agreed,
    ),
    row(
        FactKind::MoneyHoldReleased,
        OwnerLane::ThrottleRuntime,
        RecordFamily::MoneyHold,
        Revision,
        Retire,
        HOLD_REQUIRED,
        Some(NodeKind::Hold),
        HOLD_EDGES,
        PayloadShape::MoneyHold,
        Agreed,
    ),
    // ----------------------------------------------------------- Rocket!
    row(
        FactKind::RocketTurnOpened,
        OwnerLane::Rocket,
        RecordFamily::RocketTurn,
        Occurrence,
        Assert,
        SESSION_ONLY,
        Some(NodeKind::Turn),
        TURN_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::RocketTurnClosed,
        OwnerLane::Rocket,
        RecordFamily::RocketTurn,
        Occurrence,
        Assert,
        SESSION_ONLY,
        Some(NodeKind::Turn),
        TURN_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::RocketReasoningReferenced,
        OwnerLane::Rocket,
        RecordFamily::RocketReasoning,
        Occurrence,
        Assert,
        SESSION_TURN,
        Some(NodeKind::Reasoning),
        ROCKET_REASONING_REFERENCED_EDGES,
        PayloadShape::Reasoning,
        Agreed,
    ),
    row(
        FactKind::RocketContextInjected,
        OwnerLane::Rocket,
        RecordFamily::RocketContextInjection,
        Occurrence,
        Assert,
        &[
            RequiredId::Session,
            RequiredId::Turn,
            RequiredId::ContextSnapshot,
        ],
        Some(NodeKind::ContextInjection),
        ROCKET_CONTEXT_INJECTED_EDGES,
        PayloadShape::ContextInjection,
        Agreed,
    ),
    row(
        FactKind::RocketProfileSelected,
        OwnerLane::Rocket,
        RecordFamily::RocketProfileSelection,
        Occurrence,
        Assert,
        &[RequiredId::Session, RequiredId::Profile],
        None,
        ROCKET_PROFILE_SELECTED_EDGES,
        PayloadShape::ProfileSelection,
        Agreed,
    ),
    row(
        FactKind::RocketReplayReported,
        OwnerLane::Rocket,
        RecordFamily::RocketReplay,
        Occurrence,
        Assert,
        SESSION_TURN,
        Some(NodeKind::ReplayReport),
        ROCKET_REPLAY_REPORTED_EDGES,
        PayloadShape::ReplayReport,
        Agreed,
    ),
    // ------------------------------------------------------------ Lanes
    row(
        FactKind::LanesAttentionOpened,
        OwnerLane::Lanes,
        RecordFamily::LanesAttention,
        Revision,
        Assert,
        ATTENTION_REQUIRED,
        Some(NodeKind::Attention),
        ATTENTION_EDGES,
        PayloadShape::Attention,
        Agreed,
    ),
    row(
        FactKind::LanesAttentionClosed,
        OwnerLane::Lanes,
        RecordFamily::LanesAttention,
        Revision,
        Retire,
        ATTENTION_REQUIRED,
        Some(NodeKind::Attention),
        ATTENTION_EDGES,
        PayloadShape::Attention,
        Agreed,
    ),
    row(
        FactKind::LanesWorkspaceOpened,
        OwnerLane::Lanes,
        RecordFamily::LanesWorkspace,
        Revision,
        Assert,
        NONE_REQUIRED,
        Some(NodeKind::Workspace),
        NO_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesWorkspaceClosed,
        OwnerLane::Lanes,
        RecordFamily::LanesWorkspace,
        Revision,
        Retire,
        NONE_REQUIRED,
        Some(NodeKind::Workspace),
        NO_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneOpened,
        OwnerLane::Lanes,
        RecordFamily::LanesLane,
        Revision,
        Assert,
        NONE_REQUIRED,
        Some(NodeKind::Lane),
        NO_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneClosed,
        OwnerLane::Lanes,
        RecordFamily::LanesLane,
        Revision,
        Retire,
        NONE_REQUIRED,
        Some(NodeKind::Lane),
        NO_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneInWorkspaceOpened,
        OwnerLane::Lanes,
        RecordFamily::LanesLaneInWorkspace,
        Revision,
        Assert,
        LANE_IN_WORKSPACE_REQUIRED,
        None,
        LANE_IN_WORKSPACE_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneInWorkspaceClosed,
        OwnerLane::Lanes,
        RecordFamily::LanesLaneInWorkspace,
        Revision,
        Retire,
        LANE_IN_WORKSPACE_REQUIRED,
        None,
        LANE_IN_WORKSPACE_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneHostedByOpened,
        OwnerLane::Lanes,
        RecordFamily::LanesLaneHostedBy,
        Revision,
        Assert,
        LANE_HOSTED_BY_REQUIRED,
        None,
        LANE_HOSTED_BY_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneHostedByClosed,
        OwnerLane::Lanes,
        RecordFamily::LanesLaneHostedBy,
        Revision,
        Retire,
        LANE_HOSTED_BY_REQUIRED,
        None,
        LANE_HOSTED_BY_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneRunsSessionOpened,
        OwnerLane::Lanes,
        RecordFamily::LanesLaneRunsSession,
        Revision,
        Assert,
        LANE_RUNS_SESSION_REQUIRED,
        None,
        LANE_RUNS_SESSION_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneRunsSessionClosed,
        OwnerLane::Lanes,
        RecordFamily::LanesLaneRunsSession,
        Revision,
        Retire,
        LANE_RUNS_SESSION_REQUIRED,
        None,
        LANE_RUNS_SESSION_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneJobOpened,
        OwnerLane::Lanes,
        RecordFamily::LanesLaneJob,
        Revision,
        Assert,
        LANE_JOB_REQUIRED,
        None,
        LANE_JOB_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    row(
        FactKind::LanesLaneJobClosed,
        OwnerLane::Lanes,
        RecordFamily::LanesLaneJob,
        Revision,
        Retire,
        LANE_JOB_REQUIRED,
        None,
        LANE_JOB_EDGES,
        PayloadShape::None,
        Agreed,
    ),
    // ---------------------------------------------------------- Reactor
    row(
        FactKind::BuildJobAdmitted,
        OwnerLane::Reactor,
        RecordFamily::BuildJob,
        Revision,
        Assert,
        NONE_REQUIRED,
        Some(NodeKind::Job),
        BUILD_JOB_ADMITTED_EDGES,
        PayloadShape::BuildJob,
        Proposed,
    ),
    row(
        FactKind::BuildJobEnded,
        OwnerLane::Reactor,
        RecordFamily::BuildJob,
        Revision,
        Assert,
        BUILD_JOB_ENDED_REQUIRED,
        Some(NodeKind::Job),
        BUILD_JOB_ENDED_EDGES,
        PayloadShape::BuildJob,
        Proposed,
    ),
    row(
        FactKind::BuildArtifactProduced,
        OwnerLane::Reactor,
        RecordFamily::BuildArtifact,
        Occurrence,
        Assert,
        JOB_ONLY,
        Some(NodeKind::Artifact),
        BUILD_ARTEFACT_PRODUCED_EDGES,
        PayloadShape::Artifact,
        Proposed,
    ),
    row(
        FactKind::EvalRunRecorded,
        OwnerLane::Reactor,
        RecordFamily::EvalRun,
        Occurrence,
        Assert,
        JOB_ONLY,
        Some(NodeKind::EvalRun),
        EVAL_RUN_RECORDED_EDGES,
        PayloadShape::EvalRun,
        Proposed,
    ),
    row(
        FactKind::EvalVerdictRecorded,
        OwnerLane::Reactor,
        RecordFamily::EvalVerdict,
        Occurrence,
        Assert,
        PRINCIPAL_ONLY,
        Some(NodeKind::Verdict),
        EVAL_VERDICT_RECORDED_EDGES,
        PayloadShape::Verdict,
        Proposed,
    ),
    row(
        FactKind::ResourceGenerationObserved,
        OwnerLane::Reactor,
        RecordFamily::ResourceGeneration,
        Occurrence,
        Assert,
        NONE_REQUIRED,
        Some(NodeKind::Resource),
        RESOURCE_GENERATION_OBSERVED_EDGES,
        PayloadShape::ResourceGeneration,
        Proposed,
    ),
    // ------------------------------------- projection maintenance (A11)
    maintenance(row(
        FactKind::GraphProjectionPublished,
        OwnerLane::GraphLake,
        RecordFamily::GraphProjection,
        Occurrence,
        Assert,
        NONE_REQUIRED,
        Some(NodeKind::ProjectionPublication),
        NO_EDGES,
        PayloadShape::Publication,
        Proposed,
    )),
    maintenance(row(
        FactKind::GraphSealRecorded,
        OwnerLane::GraphLake,
        RecordFamily::GraphSeal,
        Occurrence,
        Assert,
        NONE_REQUIRED,
        Some(NodeKind::Seal),
        GRAPH_SEAL_RECORDED_EDGES,
        PayloadShape::SealRecord,
        Proposed,
    )),
    maintenance(row(
        FactKind::GraphRebuildStarted,
        OwnerLane::GraphLake,
        RecordFamily::GraphRebuild,
        Revision,
        Assert,
        NONE_REQUIRED,
        Some(NodeKind::Rebuild),
        NO_EDGES,
        PayloadShape::Rebuild,
        Proposed,
    )),
    maintenance(row(
        FactKind::GraphRebuildCompleted,
        OwnerLane::GraphLake,
        RecordFamily::GraphRebuild,
        Revision,
        Assert,
        NONE_REQUIRED,
        Some(NodeKind::Rebuild),
        NO_EDGES,
        PayloadShape::Rebuild,
        Proposed,
    )),
    maintenance(row(
        FactKind::WorkGraphMaintenanceAdmitted,
        OwnerLane::Service,
        RecordFamily::WorkGraphMaintenance,
        Revision,
        Assert,
        OPERATION_ONLY,
        Some(NodeKind::MaintenanceJob),
        GRAPH_MAINTENANCE_EDGES,
        PayloadShape::MaintenanceJob,
        Proposed,
    )),
    maintenance(row(
        FactKind::WorkGraphMaintenanceEnded,
        OwnerLane::Service,
        RecordFamily::WorkGraphMaintenance,
        Revision,
        Assert,
        OPERATION_ONLY,
        Some(NodeKind::MaintenanceJob),
        GRAPH_MAINTENANCE_EDGES,
        PayloadShape::MaintenanceJob,
        Proposed,
    )),
    // -------------------------------------------------------------- CTX
    row(
        FactKind::CtxItemRetained,
        OwnerLane::Ctx,
        RecordFamily::CtxItemRevision,
        Revision,
        Assert,
        CTX_REQUIRED_ITEM,
        Some(NodeKind::ContextItemRevision),
        CTX_ITEM_RETAINED_EDGES,
        PayloadShape::ContextItemRevision,
        Proposed,
    ),
    row(
        FactKind::CtxSpanRecorded,
        OwnerLane::Ctx,
        RecordFamily::CtxSpan,
        Revision,
        Assert,
        CTX_REQUIRED_SPAN,
        Some(NodeKind::ContextSpan),
        CTX_SPAN_RECORDED_EDGES,
        PayloadShape::ContextSpan,
        Proposed,
    ),
    row(
        FactKind::CtxSnapshotSealed,
        OwnerLane::Ctx,
        RecordFamily::CtxSnapshot,
        Revision,
        Assert,
        CTX_REQUIRED_SNAPSHOT,
        Some(NodeKind::ContextSnapshot),
        CTX_SNAPSHOT_SEALED_EDGES,
        PayloadShape::ContextSnapshot,
        Proposed,
    ),
    row(
        FactKind::CtxViewCompiled,
        OwnerLane::Ctx,
        RecordFamily::CtxView,
        Revision,
        Assert,
        CTX_REQUIRED_VIEW,
        Some(NodeKind::ContextView),
        CTX_VIEW_COMPILED_EDGES,
        PayloadShape::ContextView,
        Proposed,
    ),
    row(
        FactKind::CtxRecallAnswered,
        OwnerLane::Ctx,
        RecordFamily::CtxRecall,
        Revision,
        Assert,
        CTX_REQUIRED_RECALL,
        Some(NodeKind::RecallReceipt),
        CTX_RECALL_ANSWERED_EDGES,
        PayloadShape::RecallReceipt,
        Proposed,
    ),
    // ---------------------------------------------------- feed contract
    // Coverage only: no node, no edges, no required identity. Domain
    // evidence, so it triggers a publication.
    row(
        FactKind::FeedGapRecorded,
        OwnerLane::GraphLake,
        RecordFamily::FeedGap,
        Occurrence,
        Assert,
        NONE_REQUIRED,
        None,
        NO_EDGES,
        PayloadShape::FeedGap,
        Agreed,
    ),
];
