//! The Work port: submit, control and status of one attempt (decision A21;
//! `docs/architecture/cargo-and-reuse.md`, "Work port and the attempt
//! executor"; SPEC-TOOLS sections 4.3 and 4.4).
//!
//! The engine hands a tool call that policy admitted to Work as an attempt
//! and polls its status. Work owns the queue, placement, reservations and
//! receipts; the executor owns containment and capture. An attempt carries
//! the call's typed arguments as an [`AttemptPayload`] with the digest the
//! engine admitted, and, when the engine resolved the effect, the declared
//! execution context and the effect digest a decision bound
//! ([`crate::tools::effect::ResolvedEffect`]). The executor recomputes both
//! digests and refuses a mismatch ([`AttemptSpec::verified_payload`]). An
//! attempt whose result the executor cannot state is
//! [`AttemptStatus::Unknown`], and the engine then records an unresolved
//! effect, never a result (PRD section 5B.20, "Outcome unknown"). No
//! payload carries a credential, a base URL or a header block (PRD
//! RKT-SF-2).
//!
//! Secrets cross only as typed references ([`SecretRef`]): an attempt names
//! the records its process and its connector need, never a value (the
//! operator's secrets ruling). At dispatch the executor obtains a lease
//! from Throttle for the attempt's process, its purpose and an expiry, and
//! Throttle delivers the value to that one process. The engine never sees
//! a lease value, and the receipt records the references and the lease's
//! id ([`AttemptReceipt::lease_id`]), never the value.
//!
//! An operation lives in a [`WorkScope`]: the principal and the session,
//! never the engine generation and never the thread branch, so a restarted
//! engine finds its operations again. [`WorkPort::submit`] is idempotent by
//! the scoped operation id and the canonical payload, and
//! [`WorkPort::lookup`] answers for an operation id before the engine holds
//! an attempt id (`docs/architecture/verified-workspace-changes.md`,
//! "Lookup before an AttemptId exists" and "Retry means the same request";
//! hypervibe #135).
//!
//! Work also holds commissions: a task with a named receiver, under the
//! same [`WorkScope`] rule. [`WorkPort::verdict`] reads a commission's
//! current candidate with its verdict and the receiver's disposition
//! ([`CandidateVerdict`]), and [`WorkPort::record_disposition`] records
//! that disposition, or refuses it with a typed [`DispositionRefusal`]
//! (E1b, agreed with hypervibe-service). The disposition is
//! [`crate::eval::Disposition`], the one definition; Work defines no kind
//! list of its own.
//!
//! Work holds a commission's run as numbered run attempts: admission starts
//! the first, and each engine recovery under the commission starts the next
//! ([`WorkPort::begin_run_attempt`]). A run attempt lists the operation ids
//! of its model calls ([`WorkPort::record_inference`]) and of the tool
//! attempts Work linked to the commission while it was current, so the run
//! receipt joins inference facts to run attempts on operation ids (R5).
//! Both calls carry ids only, and each operation id is listed in exactly
//! one run attempt. They FAIL CLOSED: the engine never sends a model call
//! whose record failed. A commission Work holds but has not admitted, and
//! one that is finished, are refused with a typed [`CommissionRefusal`]
//! (the E1b follow-up the coordinator ruled).
//!
//! [`admission`] holds the Work admission plan a TaskSpec seals and its
//! reservation, release and refusal receipts (L24 A07 as amended;
//! `docs/contracts/hypervibe-service/work-admission-plan.md`).
//!
//! [`unresolved`] holds the body `hv.work-unresolved/1`: for an outcome
//! that `hyper work reconcile` did not confirm, the act a person owes, where
//! to look and whether running the reconcile again helps. It is a body that
//! surfaces read, and it crosses no port.
//!
//! [`tasks_schema`] exports the JSON Schema of [`TasksPage`], with Work's
//! one closed stage set, for every exporter, loader and client of the task
//! list (VIBE-3861 section 6).

pub mod admission;
mod commission;
pub mod run_cancel;
pub mod task_view;
pub mod task_view_schema;
pub mod tasks_schema;
pub mod unresolved;
pub mod wire;

pub use commission::{
    AcceptanceContract, CommissionAdmission, CommissionBudget, CommissionDeadline, CommissionState,
    CommissionView, RecipePin, TaskSpec,
};
pub use run_cancel::{
    ATTEMPTS_MORE_BESIDE_ROOM, NO_RUNNING_RUN, NO_RUNNING_RUN_RUNS_MAX, RunCancelAttempt,
    RunCancelReceipt, WorkCancelRequest,
};
pub use task_view::{
    BlockedView, CandidateView, ChangedFile, DispositionView, RejectView, RunView, TaskCommission,
    TaskPart, TaskView, ToolAttemptState, ToolAttemptView, UnknownEffect, UnknownKind, VerdictView,
    VerificationWord, WorkShowRequest,
};

use std::fmt;
use std::num::NonZeroU32;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::eval::{Disposition, Outcome, Verdict};
use crate::ident::{BoundError, Generation, Id, OperationId, ShortText};
use crate::identity::PrincipalRef;
use crate::model::wire_enum;
use crate::ports::capability::DescriptorRef;
use crate::ports::checkout::GitObjectId;
use crate::ports::identity::NativeSessionId;
use crate::tools::effect::{ExecutionContext, IsolationMechanism, ResolvedEffect};
use crate::tools::footprint::RequestFootprint;
use crate::tools::native::{
    ApplyPatchArgs, EditArgs, GlobArgs, GrepArgs, LsArgs, ReadArgs, ShellArgs, ShellInputArgs,
    ShellPollArgs, ShellStopArgs, ToolArguments, WebFetchArgs, WriteArgs, text_digest,
};
use crate::tools::result::{
    ArtifactRef, ElicitationAnswer, McpElicitationRequest, PathDigests, StructuredResult,
};
use crate::tools::secret::{LeaseId, SecretRef};

pub use crate::run_receipt::{
    JobRecord, JobRef, ReceiptReadError, RunReceipt, UsageEvidence, WorkCut,
};

/// Decode a read admission's bounded thread ID with Work's refusal word.
///
/// # Errors
///
/// Invalid IDs report `execution_context_invalid`, the field, and its bound.
pub fn deserialize_read_thread<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Id, D::Error> {
    deserialize_read_id(deserializer, "thread")
}

/// Decode a read admission's bounded turn ID with Work's refusal word.
///
/// # Errors
///
/// Invalid IDs report `execution_context_invalid`, the field, and its bound.
pub fn deserialize_read_turn<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Id, D::Error> {
    deserialize_read_id(deserializer, "turn")
}

fn deserialize_read_id<'de, D: Deserializer<'de>>(
    deserializer: D,
    field: &str,
) -> Result<Id, D::Error> {
    Id::deserialize(deserializer).map_err(|error| {
        serde::de::Error::custom(format!(
            "execution_context_invalid ({}): {field} must be a nonempty token of at most {} bytes: {error}",
            crate::refusal::RefusalCode::ProfileUnqualified.as_str(),
            crate::ident::ID_MAX_BYTES,
        ))
    })
}

/// The executor port under Work, re-exported here (the one-bus design: one
/// trait in `hv-contracts::ports::work`).
pub use super::execution::{
    DispatchError, ExecutionError, ExecutionFact, ExecutionFactKind, ExecutionPort, ExecutorId,
    Observation, Taken,
};

/// What the engine asks Work to run: one tool call of one turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptSpec {
    /// The attempt's operation id, stable across retries of the same
    /// submission (harness model HC-3 item 7).
    pub operation_id: OperationId,
    /// The scope the operation id lives in. Required: an attempt with no
    /// scope could be neither looked up nor told apart from another
    /// caller's.
    pub scope: WorkScope,
    /// The engine generation that submitted it (PRD section 5B.4). It is
    /// not part of the scope.
    pub generation: Generation,
    /// The `rocket.app/1` thread id, with the same bound and alphabet as
    /// the protocol's `ThreadId`: [`Id`].
    pub thread: Id,
    /// The `rocket.app/1` turn id, with the same bound and alphabet as
    /// the protocol's `TurnId`: [`Id`].
    pub turn: Id,
    /// The model's call id for the tool call.
    pub call_id: String,
    /// The tool that runs the command.
    pub tool: String,
    /// The call's one-line form, for people and for records written before
    /// `payload`.
    pub command: String,
    /// The working directory, when the call names one.
    pub cwd: Option<String>,
    /// The tool descriptor revision that admitted the call, so the effect
    /// owner rechecks against it (decision A11). Absent in messages written
    /// before descriptors existed.
    #[serde(default)]
    pub descriptor: Option<DescriptorRef>,
    /// What to run (SPEC-TOOLS decision D-T5). `None` only in records
    /// written before this field; the executor refuses it then.
    #[serde(default)]
    pub payload: Option<AttemptPayload>,
    /// The footprint the engine admitted. The executor touches nothing
    /// outside it.
    #[serde(default)]
    pub footprint: Option<RequestFootprint>,
    /// `sha256:<hex>` of the canonical arguments the engine admitted
    /// ([`AttemptPayload::arguments_digest`]).
    #[serde(default)]
    pub arguments_digest: Option<String>,
    /// The execution context the effect declared. With the payload and the
    /// footprint it makes the resolved effect recomputable
    /// ([`AttemptSpec::resolved_effect`]). Absence means `None`; an
    /// explicit `null` is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub context: Option<ExecutionContext>,
    /// The secrets the call's process receives in its environment, as
    /// typed references, never values. The executor obtains a lease for
    /// them from Throttle at dispatch.
    #[serde(default)]
    pub env_refs: Vec<SecretRef>,
    /// The credentials the call uses otherwise (a connector's account, a
    /// file descriptor), as typed references under Throttle's custody,
    /// never secret values.
    #[serde(default)]
    pub credential_refs: Vec<SecretRef>,
    /// `sha256:<hex>` of the resolved effect a decision covered
    /// ([`ResolvedEffect::effect_digest`]). Present exactly when the effect
    /// is recomputable from this attempt.
    #[serde(default)]
    pub effect_digest: Option<String>,
    /// The approval that admitted the call, when policy asked.
    #[serde(default)]
    pub approval: Option<ApprovalRef>,
    /// The policy snapshot revision the recheck before dispatch used.
    #[serde(default)]
    pub policy_revision: Option<u64>,
    /// The output the engine wants inline, in bytes; the rest spills to an
    /// artifact.
    #[serde(default)]
    pub inline_output_max_bytes: Option<u64>,
}

/// Why an executor refuses an attempt's payload before it runs anything
/// (SPEC-TOOLS section 4.4 item 1). The executor puts
/// [`PayloadRefusal::reason`] in [`WorkError::Refused`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PayloadRefusal {
    /// The attempt has no payload (a record written before payloads).
    #[error("payload_missing")]
    Missing,
    /// The attempt names no digest, or a digest the payload does not have.
    #[error("arguments_digest_mismatch")]
    DigestMismatch,
    /// The effect digest is not the one recomputed from the attempt: it is
    /// absent while the effect is recomputable, present while it is not,
    /// different from the recomputed one, or different from the digest
    /// the approval bound.
    #[error("effect_digest_mismatch")]
    EffectDigestMismatch,
}

impl PayloadRefusal {
    /// The refusal word.
    pub fn reason(self) -> &'static str {
        match self {
            PayloadRefusal::Missing => "payload_missing",
            PayloadRefusal::DigestMismatch => "arguments_digest_mismatch",
            PayloadRefusal::EffectDigestMismatch => "effect_digest_mismatch",
        }
    }
}

impl AttemptSpec {
    /// The resolved effect, when the attempt carries everything it is made
    /// of: the payload, the declared context and the footprint.
    pub fn resolved_effect(&self) -> Option<ResolvedEffect> {
        Some(ResolvedEffect {
            tool: self.tool.clone(),
            payload: self.payload.clone()?,
            cwd: self.cwd.clone(),
            context: self.context.clone()?,
            env_refs: self.env_refs.clone(),
            credential_refs: self.credential_refs.clone(),
            footprint: self.footprint.clone()?,
        })
    }

    /// The payload, when its recomputed digests are the ones the engine
    /// admitted. The executor calls this before it runs anything. The
    /// arguments digest must match the payload. The effect digest must be
    /// present exactly when the resolved effect is recomputable
    /// ([`AttemptSpec::resolved_effect`]) and then match it, and an approval
    /// that bound an effect digest must have bound this one.
    pub fn verified_payload(&self) -> Result<&AttemptPayload, PayloadRefusal> {
        let payload = self.payload.as_ref().ok_or(PayloadRefusal::Missing)?;
        match &self.arguments_digest {
            Some(admitted) if *admitted == payload.arguments_digest() => {}
            _ => return Err(PayloadRefusal::DigestMismatch),
        }
        let recomputed = self.resolved_effect().map(|effect| effect.effect_digest());
        if recomputed != self.effect_digest {
            return Err(PayloadRefusal::EffectDigestMismatch);
        }
        let bound = self
            .approval
            .as_ref()
            .and_then(|approval| approval.effect_digest.as_ref());
        if bound.is_some_and(|bound| Some(bound) != self.effect_digest.as_ref()) {
            return Err(PayloadRefusal::EffectDigestMismatch);
        }
        Ok(payload)
    }
}

/// The scope an operation id lives in: the principal and the session
/// (`docs/architecture/verified-workspace-changes.md`, "Work operation
/// scope"). It never includes the engine generation, so recovery across a
/// restart finds the operation, and never the thread branch. A lookup or a
/// submission under another scope reads as [`WorkError::NotFound`] and
/// leaks nothing of the record. Work owners key their records on it as it
/// is, so its shape is part of the contract.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkScope {
    /// The principal the session runs for, exactly as the host or the
    /// authenticated transport asserted it: a reference, never a
    /// credential. It is text, and not a [`PrincipalRef`], by design: the
    /// host names the principal by a bare id (the `lanes.bridge/1` hello's
    /// `principal`, such as `usr-host`), with no principal kind and no
    /// organization, so the engine has no registered reference to give.
    /// Work compares it byte for byte to tell callers apart and never
    /// resolves it; who may approve is judged on [`ApprovalRef::approver`],
    /// never on this text.
    pub principal: String,
    /// The session, as `Attribution.session` names it: Rocket!'s native
    /// session id, grammar-checked like every session identity in the
    /// ports. Its wire form is the id's text.
    pub session: NativeSessionId,
}

/// The producer's candidate claim. Work derives the verification case itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateRef {
    /// The completed producing attempt of this commission.
    pub attempt: AttemptId,
    /// The committed candidate digest.
    pub digest: GitObjectId,
    /// The full Git ref naming that digest.
    pub candidate_ref: crate::eval::CandidateRef,
}

wire_enum! {
    /// Scoped proposal details, owned by hypervibe-service. These are not refusals.
    pub enum UnverifiableReason {
        /// No resolved check was sealed.
        NoCheckSealed = "no_check_sealed",
        /// No inventory repository was sealed.
        NoRepositorySealed = "no_repository_sealed",
        /// No base commit was sealed.
        NoBaseSealed = "no_base_sealed",
    }
}

/// The recorded proposal's result. An unverifiable candidate is still recorded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Proposed {
    /// Work recorded exactly one verification attempt with the candidate.
    VerificationRequested {
        /// The verification attempt, stable across repeated proposals.
        attempt: AttemptId,
    },
    /// The sealed task lacks an input; no verification attempt was scheduled.
    Unverifiable {
        /// The first missing input, in check, repository, base order.
        reason: UnverifiableReason,
    },
}

/// What an attempt runs, one variant per native tool that reaches a port,
/// plus MCP and opaque calls; adjacently tagged (`kind`, `body`). Pure
/// reads (`read`, `ls`, `glob`, `grep`) may go through either port: through
/// Work, so one executor serves reads and effects, or through the
/// capability port once a capability adapter serves them (cross-check
/// section 5, "the shortest honest path"). Engine-internal tools reach no
/// port, so they have no variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AttemptPayload {
    /// A Work-derived verification case and the sealed contract's verifier.
    /// Reactor must check that the ref names the digest, the candidate descends
    /// from the sealed base, and source_revision equals the candidate.
    Verification {
        /// The complete case derived from recorded inputs.
        case: crate::eval::EvalCase,
        /// The named independent verifier; executor identity is evidence only.
        verifier: PrincipalRef,
    },
    /// `read`: a pure read.
    Read(ReadArgs),
    /// `ls`: a pure read.
    Ls(LsArgs),
    /// `glob`: a pure read.
    Glob(GlobArgs),
    /// `grep`: a pure read.
    Grep(GrepArgs),
    /// `write`.
    Write(WriteArgs),
    /// `edit`.
    Edit(EditArgs),
    /// `apply_patch`.
    ApplyPatch(ApplyPatchArgs),
    /// `shell`.
    Shell(ShellArgs),
    /// `shell_poll`: a read of a live stream, which goes through Work.
    ShellPoll(ShellPollArgs),
    /// `shell_input`.
    ShellInput(ShellInputArgs),
    /// `shell_stop`.
    ShellStop(ShellStopArgs),
    /// `web_fetch`: a network read, which goes through Work.
    WebFetch(WebFetchArgs),
    /// An MCP call with an effect or an unknown effect class.
    Mcp {
        /// The MCP server.
        server: String,
        /// The tool, as the server names it.
        tool: String,
        /// The arguments, as the model gave them.
        arguments: String,
        /// The server connection generation the call was admitted under.
        generation: u32,
    },
    /// A tool with a conservative descriptor and no typed arguments.
    Opaque {
        /// The tool.
        tool: String,
        /// The arguments, as the model gave them.
        arguments: String,
    },
}

impl AttemptPayload {
    /// The payload of typed native arguments: total for every tool that
    /// reaches a port, pure reads included; `None` for the engine-internal
    /// tools ([`crate::tools::native::NativeTool::is_engine_internal`]).
    pub fn from_arguments(arguments: &ToolArguments) -> Option<AttemptPayload> {
        match arguments {
            ToolArguments::Read(args) => Some(AttemptPayload::Read(args.clone())),
            ToolArguments::Ls(args) => Some(AttemptPayload::Ls(args.clone())),
            ToolArguments::Glob(args) => Some(AttemptPayload::Glob(args.clone())),
            ToolArguments::Grep(args) => Some(AttemptPayload::Grep(args.clone())),
            ToolArguments::Write(args) => Some(AttemptPayload::Write(args.clone())),
            ToolArguments::Edit(args) => Some(AttemptPayload::Edit(args.clone())),
            ToolArguments::ApplyPatch(args) => Some(AttemptPayload::ApplyPatch(args.clone())),
            ToolArguments::Shell(args) => Some(AttemptPayload::Shell(args.clone())),
            ToolArguments::ShellPoll(args) => Some(AttemptPayload::ShellPoll(args.clone())),
            ToolArguments::ShellInput(args) => Some(AttemptPayload::ShellInput(args.clone())),
            ToolArguments::ShellStop(args) => Some(AttemptPayload::ShellStop(args.clone())),
            ToolArguments::WebFetch(args) => Some(AttemptPayload::WebFetch(args.clone())),
            ToolArguments::AskUser(_)
            | ToolArguments::Todo(_)
            | ToolArguments::ContextEdit(_)
            | ToolArguments::MemoryWrite(_)
            | ToolArguments::SpawnAgent(_)
            | ToolArguments::SendMessage(_)
            | ToolArguments::WaitAgent(_)
            | ToolArguments::InterruptAgent(_)
            | ToolArguments::ListAgents(_) => None,
        }
    }

    /// The canonical arguments digest, `sha256:<hex>`.
    ///
    /// Native tools hash their argument struct as compact JSON in declaration
    /// order ([`ToolArguments::digest`]). MCP and opaque calls hash raw argument text.
    /// Verification hashes the complete case and named verifier as compact JSON.
    /// Producers and executors use this function to bind the admitted payload.
    pub fn arguments_digest(&self) -> String {
        let typed = match self {
            AttemptPayload::Verification { case, verifier } => {
                return text_digest(
                    &serde_json::to_string(&(case, verifier))
                        .expect("verification contract values encode"),
                );
            }
            AttemptPayload::Read(args) => ToolArguments::Read(args.clone()),
            AttemptPayload::Ls(args) => ToolArguments::Ls(args.clone()),
            AttemptPayload::Glob(args) => ToolArguments::Glob(args.clone()),
            AttemptPayload::Grep(args) => ToolArguments::Grep(args.clone()),
            AttemptPayload::Write(args) => ToolArguments::Write(args.clone()),
            AttemptPayload::Edit(args) => ToolArguments::Edit(args.clone()),
            AttemptPayload::ApplyPatch(args) => ToolArguments::ApplyPatch(args.clone()),
            AttemptPayload::Shell(args) => ToolArguments::Shell(args.clone()),
            AttemptPayload::ShellPoll(args) => ToolArguments::ShellPoll(args.clone()),
            AttemptPayload::ShellInput(args) => ToolArguments::ShellInput(args.clone()),
            AttemptPayload::ShellStop(args) => ToolArguments::ShellStop(args.clone()),
            AttemptPayload::WebFetch(args) => ToolArguments::WebFetch(args.clone()),
            AttemptPayload::Mcp { arguments, .. } | AttemptPayload::Opaque { arguments, .. } => {
                return text_digest(arguments);
            }
        };
        typed.digest()
    }
}

wire_enum! {
    /// Which approval answer admitted a call (the `rocket.app/1` approval
    /// decisions that allow).
    pub enum ApprovalDecisionWord {
        /// Allowed this once.
        AllowOnce = "allow_once",
        /// Allowed by a session grant with a scope ceiling: a tool, a
        /// specifier and an expiry ([`crate::ports::policy::SessionGrant`]).
        AllowAlways = "allow_always",
        /// Allowed by a tool-wide session grant: this tool, any arguments, for
        /// this session (VIBE-3724).
        AllowTool = "allow_tool",
        /// Allowed by an all-built-in-tools session grant: every contained
        /// built-in call, for this session (VIBE-3724).
        AllowAllTools = "allow_all_tools",
    }
}

/// The approval that admitted a call: what was answered, by whom, and what
/// the answer binds (`docs/architecture/verified-workspace-changes.md`,
/// "Exact review and execution binding"). The binding members default, so
/// a reference written before them still decodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRef {
    /// The request, as text.
    pub request: String,
    /// The revision answered.
    pub revision: u64,
    /// The answer.
    pub decision: ApprovalDecisionWord,
    /// The surface that answered, as the host asserted it.
    #[serde(default)]
    pub answered_via: Option<String>,
    /// The person, as the host asserted it: a display name. Policy never
    /// reads it; it reads [`ApprovalRef::approver`].
    #[serde(default)]
    pub principal: Option<String>,
    /// The principal that answered, as the host asserted it from its
    /// authenticated transport (`hv_contracts::identity`; a reference is
    /// not a credential). A `human_only` request needs a person here
    /// ([`ApprovalRef::satisfies_human_only`]); a lane agent, a machine, a
    /// device or no approver is refused `human_only_requires_person`
    /// (DECISIONS "E1 policy gaps from Reactor's hv-policy draft (#189)",
    /// item 3). `None` in references written before it existed.
    #[serde(default)]
    pub approver: Option<PrincipalRef>,
    /// The effect digest the answer binds
    /// ([`ResolvedEffect::effect_digest`]). The executor refuses an attempt
    /// whose effect digest is another one.
    #[serde(default)]
    pub effect_digest: Option<String>,
    /// The policy or grant revision the request was made under.
    #[serde(default)]
    pub policy_revision: Option<u64>,
    /// When the answer stops admitting the effect, milliseconds since the
    /// Unix epoch. The effect owner rechecks it at dispatch.
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,
}

impl ApprovalRef {
    /// Whether this approval satisfies a `human_only` request
    /// (`ToolRequest::human_only`): its [`approver`](Self::approver) is a
    /// person principal (DECISIONS "E1 policy gaps from Reactor's hv-policy
    /// draft (#189)", item 3). A person's answer admits the one call it
    /// answers, `allow_once` or `allow_always` alike: the ruling judges the
    /// approver, and `allow_always` is itself an answer only a person may
    /// give. The [`SessionGrant`](crate::ports::policy::SessionGrant) an
    /// `allow_always` answer creates never satisfies a later `human_only`
    /// request: a grant names no approver, so a later call needs a person's
    /// answer of its own. A lane agent's, a machine's or a device's answer,
    /// or one with no approver, does not satisfy it; policy refuses each
    /// with `PolicyRefusal::HumanOnlyRequiresPerson`. It judges the
    /// approver only; the binding members are rechecked as before.
    pub fn satisfies_human_only(&self) -> bool {
        self.approver.as_ref().is_some_and(PrincipalRef::is_person)
    }
}

/// An attempt, as Work names it. Opaque to the engine.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AttemptId(pub String);

/// A run attempt, as Work names it: one numbered try of a commission's run,
/// the grain a rework or retry renumbers. It lists the run's model-call
/// operation ids (reported through `WorkPort::record_inference`), the tool
/// attempts it made (each an [`AttemptId`]) and its jobs. It is a different
/// grain from [`AttemptId`], which names one tool call's attempt (E1), so it
/// has its own type (coordinator ruling, 9 November 2026). The run receipt
/// (`run_receipt::join::AttemptRecord`) is keyed by it. Opaque to the engine.
///
/// It is the one run-attempt type (AR-3): the run, as Work names it, and the
/// attempt's number within the run, from 1. Work stores these two parts.
/// There is no separate attempt-number type: [`RunAttemptId::number`] is the
/// number. The text form `<run>#<number>`, such as `run-1#2`, exists only on
/// the wire and in display: serde writes it, [`RunAttemptId::parse`] reads it
/// back, and `Display` prints it. Since a run holds no `#`, the text names
/// exactly one run and number, so one run attempt has exactly one text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunAttemptId {
    run: Id,
    number: NonZeroU32,
}

/// The separator between the run and the number in a [`RunAttemptId`]'s
/// text form.
const SEPARATOR: char = '#';

/// Why a run and a number, or a text, are not a [`RunAttemptId`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RunAttemptIdError {
    /// The run holds `#`, the separator of the text form.
    #[error("run attempt id: the run holds '#', the separator")]
    RunHoldsSeparator,
    /// The text has no `#` between a run and a number.
    #[error("run attempt id: no '#' between the run and the number")]
    MissingSeparator,
    /// The number is 0. Run attempts are numbered from 1.
    #[error("run attempt id: the number is 0; run attempts are numbered from 1")]
    ZeroNumber,
    /// The number is not plain decimal: empty, a sign such as `+`, a
    /// character other than a digit, or a leading zero.
    #[error("run attempt id: the number is not plain decimal digits without a leading zero")]
    NotDecimal,
    /// The number is larger than `u32::MAX`.
    #[error("run attempt id: the number exceeds {}", u32::MAX)]
    NumberTooLarge,
    /// The run is not a valid [`Id`].
    #[error("run attempt id: the run is not an id: {error}")]
    Run {
        /// The bound the run broke.
        error: BoundError,
    },
}

impl RunAttemptId {
    /// Run attempt `number` of `run`. A run that holds `#` is refused
    /// ([`RunAttemptIdError::RunHoldsSeparator`]): its text form would not
    /// read back as the same run and number.
    pub fn new(run: Id, number: NonZeroU32) -> Result<Self, RunAttemptIdError> {
        if run.as_str().contains(SEPARATOR) {
            return Err(RunAttemptIdError::RunHoldsSeparator);
        }
        Ok(Self { run, number })
    }

    /// Read the text form `<run>#<number>`. It splits at the last `#` and
    /// refuses a text with no `#`, a number of 0, a number that is not plain
    /// decimal (a sign, another character or a leading zero), a number
    /// above `u32::MAX`, a run that is not a valid [`Id`] and a run that
    /// holds `#`.
    pub fn parse(text: &str) -> Result<Self, RunAttemptIdError> {
        let (run, number) = text
            .rsplit_once(SEPARATOR)
            .ok_or(RunAttemptIdError::MissingSeparator)?;
        let number = parse_number(number)?;
        let run = Id::new(run).map_err(|error| RunAttemptIdError::Run { error })?;
        Self::new(run, number)
    }

    /// The run, as Work names it.
    pub fn run(&self) -> &Id {
        &self.run
    }

    /// The attempt's number within the run, from 1.
    pub fn number(&self) -> NonZeroU32 {
        self.number
    }
}

/// A run attempt number in plain decimal: digits only, no sign, no leading
/// zero, from 1 to `u32::MAX`.
fn parse_number(text: &str) -> Result<NonZeroU32, RunAttemptIdError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RunAttemptIdError::NotDecimal);
    }
    if text == "0" {
        return Err(RunAttemptIdError::ZeroNumber);
    }
    if text.starts_with('0') {
        return Err(RunAttemptIdError::NotDecimal);
    }
    let number: u32 = text
        .parse()
        .map_err(|_| RunAttemptIdError::NumberTooLarge)?;
    NonZeroU32::new(number).ok_or(RunAttemptIdError::ZeroNumber)
}

impl fmt::Display for RunAttemptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{SEPARATOR}{}", self.run, self.number)
    }
}

impl Serialize for RunAttemptId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RunAttemptId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A control the engine may send to a submitted attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptControl {
    /// Stop the attempt. An acknowledgement does not prove the effect
    /// stopped (PRD section 5B.17, "Cancel"); the status says.
    Cancel,
    /// Answer the elicitation the attempt waits on
    /// ([`AttemptStatus::AwaitingInput`]); the executor continues the same
    /// call.
    Answer(ElicitationAnswer),
}

/// The failure codes an executor puts in [`AttemptStatus::Failed`]: the
/// proposed contract value `tools.failure_codes`, a closed list the engine
/// maps to error items. The first seventeen are SPEC-TOOLS section 4.4
/// item 10's. The next two are the E1 failure-code decision (Reactor, 8
/// November): `preimage_mismatch`, a write or an edit whose journaled read
/// is stale, and `not_text`, an edit or a patch whose target is not UTF-8.
/// `io_failed`, a file operation that failed for a reason other than permission,
/// a missing path or a directory (Reactor, ops-economics-10).
/// [`ATTEMPT_CONFLICT`], the hand-over's coded first `Failed` (integration,
/// 16 November). [`DECLINED_TURN_ENDED`], the decline of an attempt whose
/// turn a person had ended, by the claim driver or by the tool executor's
/// own dispatch (hypervibe-service's name, the coordinator's ruling R305
/// (14) and (20), 18 November).
pub const FAILURE_CODES: &[&str] = &[
    "edit_no_match",
    "edit_ambiguous",
    "patch_failed",
    "path_not_found",
    "path_is_directory",
    "permission_denied",
    "footprint_escape",
    "protected_path",
    "sandbox_unavailable",
    "timeout",
    "session_unknown",
    "fetch_refused_loopback",
    "fetch_too_large",
    "fetch_failed",
    "mcp_stale_schema",
    "mcp_server_unavailable",
    "artifact_unsaved",
    "preimage_mismatch",
    "not_text",
    "io_failed",
    ATTEMPT_CONFLICT,
    DECLINED_TURN_ENDED,
];

/// The code of the hand-over's coded first `Failed` report
/// ([`ReportObservation::Status`](crate::ports::execution::handoff::ReportObservation::Status)):
/// the executor's ledger already holds the attempt id with another spec, and
/// the delivered spec did not run there. The one source of the word: the
/// node's claim driver names this constant and no literal of its own.
pub const ATTEMPT_CONFLICT: &str = "attempt_conflict";

/// The code of a decline for an ended turn: the attempt belongs to a turn a
/// person had ended and the executor's ledger holds no record of it, so it
/// was refused before it started. By the ledger's rule (a record is written
/// durably before any effect runs) it did not run. Two roads give the code,
/// by one function of the node: the claim driver, which then does not ask
/// its executor's port, and the tool executor's own dispatch, on the road
/// with no driver. The one source of the word: that function names this
/// constant and no literal of its own, and nothing else writes it.
pub const DECLINED_TURN_ENDED: &str = "declined_turn_ended";

/// Where an attempt is, as Work reports it.
///
/// A completed attempt carries its typed result, its artifact and its file
/// digests beside the output, so it is the largest variant; the engine
/// reads one status at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AttemptStatus {
    /// Waiting for placement.
    Queued,
    /// Executing.
    Running,
    /// Finished with a known result.
    Completed {
        /// The process exit code.
        exit_code: i64,
        /// The captured output.
        output: String,
        /// Whether the executor cut the output.
        truncated: bool,
        /// How long it ran, in milliseconds.
        duration_ms: u64,
        /// The result's typed head.
        #[serde(default)]
        structured: Option<StructuredResult>,
        /// The whole output or file, by reference.
        #[serde(default)]
        artifact: Option<ArtifactRef>,
        /// The written files' digests before the call.
        #[serde(default)]
        preimage: Option<PathDigests>,
        /// The written files' digests after the call.
        #[serde(default)]
        postimage: Option<PathDigests>,
    },
    /// Failed before producing a result.
    Failed {
        /// Why, for a person.
        reason: String,
        /// One of [`FAILURE_CODES`], when the executor names one.
        #[serde(default)]
        code: Option<String>,
    },
    /// Stopped by a cancel.
    Cancelled,
    /// The executor cannot say what happened (PRD section 5B.20, "Outcome
    /// unknown"). The engine records the effect as unresolved, never as a
    /// result.
    Unknown,
    /// The call's connector needs input (an MCP elicitation, SPEC-TOOLS
    /// decision D-T12). The attempt stays open; the answer goes back as
    /// [`AttemptControl::Answer`].
    AwaitingInput(McpElicitationRequest),
}

impl AttemptStatus {
    /// Whether the attempt has a settled result: completed, failed or
    /// cancelled. Queued, running, unknown and input-awaiting attempts are
    /// not settled.
    pub fn is_settled(&self) -> bool {
        matches!(
            self,
            AttemptStatus::Completed { .. }
                | AttemptStatus::Failed { .. }
                | AttemptStatus::Cancelled
        )
    }
}

/// What Work recorded when it admitted an attempt: the digests it verified,
/// the isolation the executor runs under, and the secrets the attempt named
/// with the lease that covered them. It records references and a lease id
/// only, never a secret value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptReceipt {
    /// The arguments digest the attempt carried. `None` only for an attempt
    /// written before payloads, which an executor refuses.
    pub arguments_digest: Option<String>,
    /// The effect digest the attempt carried, when it carried one.
    pub effect_digest: Option<String>,
    /// The tool descriptor revision that admitted the attempt, as recorded on
    /// its [`AttemptSpec`], so the engine compares it on replay (A11, WP-10).
    /// Absent when the attempt carried no descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<DescriptorRef>,
    /// The isolation mechanism the executor ran the attempt under: the same
    /// word as the declared [`ExecutionContext::isolation`] (`none` in
    /// wave 1: no OS boundary).
    pub isolation: IsolationMechanism,
    /// The environment references the attempt named
    /// ([`AttemptSpec::env_refs`]).
    #[serde(default)]
    pub env_refs: Vec<SecretRef>,
    /// The credential references the attempt named
    /// ([`AttemptSpec::credential_refs`]).
    #[serde(default)]
    pub credential_refs: Vec<SecretRef>,
    /// The id of the lease Throttle granted for those references at
    /// dispatch: opaque, and never the value it delivered. `None` when the
    /// attempt named no secret, or before a lease was granted. The lease's
    /// own shape is Throttle's and the service's.
    #[serde(default)]
    pub lease_id: Option<LeaseId>,
}

/// What Work knows of one scoped operation id
/// (`docs/architecture/verified-workspace-changes.md`, "Lookup before an
/// AttemptId exists").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Lookup {
    /// Work committed the admission. The attempt's status is read through
    /// [`WorkPort::status`].
    Admitted {
        /// The attempt.
        attempt: AttemptId,
        /// What Work recorded at admission.
        receipt: AttemptReceipt,
    },
    /// Work refused the operation; nothing ran.
    Refused {
        /// Why, for a person.
        reason: String,
    },
    /// Work holds the operation and has decided neither admission nor
    /// refusal yet.
    Pending,
    /// Work holds requests under this operation id that do not agree on one
    /// payload. Nothing ran for the disagreeing request; the caller
    /// reconciles explicitly and never retries under this id.
    Conflicting,
    /// Work cannot say whether the operation was admitted (a lost record, a
    /// remote owner without an authoritative lookup). The caller keeps the
    /// effect unresolved and never mints a new operation id for it.
    Indeterminate,
}

/// The word that begins a [`WorkError::Refused`] reason when a page of
/// [`WorkPort::tasks`] meets a stored member of the caller's own task that is
/// not a contract value: the page is refused by name, never shown short. It
/// crosses the wire inside a `WorkReply` of kind `error`. A person reads
/// rocket-ux-mockup's ruled sentence (r2, 21 Nov 2026): "The task list could
/// not be read: one of your tasks is stored in a form this version cannot
/// read, so no part of the list is shown." then `code task_list_record_unfit`;
/// the reason's member and task id go in Details, never in the sentence.
pub const TASK_LIST_RECORD_UNFIT: &str = "task_list_record_unfit";

/// The refusal word of a task show whose stored record holds a member over
/// its bound or one that is not a contract value: the show is refused by
/// name, never shown short (row 4; the list's rule). The reason is
/// `task_record_unfit: the stored ‹member› of task ‹shown_id›`. It crosses
/// the wire inside a `WorkReply` of kind `error`; rocket-ux-mockup gives
/// the sentence a person reads.
pub const TASK_RECORD_UNFIT: &str = "task_record_unfit";

/// The refusal word of a call that would continue a run a person cancelled
/// (`hyper work cancel <run>`): a model call or a submit on it, or a new run
/// begun by the session that held it. It crosses the wire inside a
/// `WorkReply` of kind `error`, as `{"refused": {"reason": "run_cancelled"}}`.
pub const RUN_CANCELLED: &str = "run_cancelled";

/// Why Work refused a call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkError {
    /// Work refused the submission or control.
    #[error("refused: {reason}")]
    Refused {
        /// Why, for a person.
        reason: String,
    },
    /// Work cannot be reached now.
    #[error("work unavailable")]
    Unavailable,
    /// Work knows no such attempt, or no such operation in the caller's
    /// scope, or no commission in that scope.
    #[error("attempt not found")]
    NotFound,
    /// The operation id is held in this scope with another payload. Nothing
    /// ran for this request.
    #[error("conflicting operation")]
    Conflicting,
    /// Work refused to record a disposition, for the typed reason
    /// ([`WorkPort::record_disposition`]). Nothing was recorded.
    #[error("disposition refused: {0}")]
    Disposition(DispositionRefusal),
    /// Work refused admission or a run attempt's record for the commission's
    /// state, for the typed reason ([`WorkPort::admit`],
    /// [`WorkPort::record_inference`], [`WorkPort::begin_run_attempt`]).
    /// No commission or run attempt was admitted by this request.
    #[error("commission refused: {0}")]
    Commission(CommissionRefusal),
    /// Work refused to link a build job.
    #[error("job refused: {0}")]
    Job(JobRefusal),
}

wire_enum! {
    /// Why a job could not be admitted to a commissioned run.
    pub enum JobRefusal {
        /// The BuildCTL JobId is already listed for another operation.
        Listed = "job_listed",
    }
}

/// Owner read of usage and journal evidence for a commissioned run.
pub trait UsageEvidencePort {
    /// Read one bounded page. The cursor is opaque and pins the first page's
    /// watermark; owner implementations refuse a cursor from another cut.
    fn usage_evidence(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        operations: &[OperationId],
        cursor: Option<&crate::ident::Opaque>,
    ) -> Result<UsageEvidence, ReceiptReadError>;
}

/// Owner read of Reactor job receipts.
pub trait JobEvidencePort {
    /// Read the receipts for the listed job identities.
    fn job_evidence(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        jobs: &[JobRef],
    ) -> Result<Vec<JobRecord>, ReceiptReadError>;
}

/// In-process composer port for the R5 run receipt.
pub trait RunReceiptPort {
    /// Compose one scoped run receipt without writing any owner record.
    fn run_receipt(
        &mut self,
        scope: &WorkScope,
        run: &CommissionId,
    ) -> Result<RunReceipt, ReceiptReadError>;
}

/// Work's build/job-linking seam.
pub trait WorkJobPort {
    /// Link a pre-minted BuildCTL job to a commission operation.
    fn admit_job(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        operation: &OperationId,
        job: JobRef,
    ) -> Result<(), WorkError>;
}

/// A commission, as Work names it: one task with a named receiver, held in
/// one [`WorkScope`] (E1b, agreed with hypervibe-service). The id is a
/// bounded token ([`Id`]), checked when it is built and when it is
/// decoded; its wire form is the text.
///
/// A rework is a new commission. A rejection that asks for a revision
/// ([`Disposition::asks_for_revision`], the `needs_revision` category) makes
/// Work mint a NEW id, whose [`CandidateVerdict::revision_of`] names the
/// commission it revises. The rejected candidate keeps its `Rejected`
/// record unchanged under the old id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommissionId(Id);

impl CommissionId {
    /// Validate and wrap `value`: a token of at most
    /// [`ID_MAX_BYTES`](crate::ident::ID_MAX_BYTES) bytes.
    pub fn new(value: &str) -> Result<Self, BoundError> {
        Id::new(value).map(Self)
    }

    /// The validated text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<&str> for CommissionId {
    type Error = BoundError;

    fn try_from(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

impl fmt::Display for CommissionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The text every [`ProjectId`] starts with.
pub const PROJECT_ID_PREFIX: &str = "project-";

/// A Work Project, as Work names it (S1, the Project in Work): `project-`
/// followed by the admitting operation's id, a UUIDv7 in canonical
/// lowercase hyphenated form, 44 bytes. Only Work mints it, once, at the
/// Project's create; a rename or an archive changes the record and never
/// the id, and no id is reused. The grammar is narrower than [`Id`]'s
/// token alphabet, so every Project id is also a valid token for a reader
/// that keys by token (lanes-core's `ProjectId::parse` takes it unchanged).
/// It is checked when it is built and when it is decoded; its wire form is
/// the text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ProjectId(Id);

impl ProjectId {
    /// Validate and wrap `value`: exactly [`PROJECT_ID_PREFIX`] and a
    /// canonical UUIDv7 operation id. Anything else is refused with
    /// [`BoundError::NotAnOperationId`].
    pub fn new(value: &str) -> Result<Self, BoundError> {
        let operation = value
            .strip_prefix(PROJECT_ID_PREFIX)
            .ok_or(BoundError::NotAnOperationId)?;
        OperationId::new(operation)?;
        Id::new(value).map(Self)
    }

    /// The Project id Work mints for the operation that creates it.
    pub fn of_operation(operation: &OperationId) -> Self {
        Self(
            Id::new(&format!("{PROJECT_ID_PREFIX}{}", operation.as_str()))
                .expect("a prefixed operation id is a token"),
        )
    }

    /// The validated text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<&str> for ProjectId {
    type Error = BoundError;

    fn try_from(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

impl fmt::Display for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ProjectId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = Id::deserialize(deserializer)?;
        Self::new(id.as_str()).map_err(serde::de::Error::custom)
    }
}

wire_enum! {
    /// A Work Project's state (S1 member 2). Archive changes the state and
    /// deletes nothing: the Project, its name and every task that names it
    /// stay readable.
    pub enum ProjectState {
        /// Tasks may name it.
        Active = "active",
        /// Kept as history: no new task names it, and it is not renamed.
        Archived = "archived",
    }
}

/// A Work Project's name is the one project label type, re-exported here
/// (integration's form for S1, 26 Nov 2026), never a second definition.
pub use crate::relay_documents::ProjectLabel;

/// One Work Project as Work answers it (S1 member 2; Master §4.1: personal
/// 0.7 holds one Work Project in one workspace, the owner its sole
/// principal). Work alone writes it: the owner creates, renames and
/// archives it (VIBE-3729 D5). The id never changes; a rename moves no
/// reference, because a task names its Project by id, never by name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectView {
    /// The stable id.
    pub project: ProjectId,
    /// The name a person gave it: one project label, the one rule for a
    /// Project's name wherever it is drawn (ONE-PROJECT-LABEL-RULE).
    pub name: ProjectLabel,
    /// Active or archived.
    pub state: ProjectState,
    /// The record revision: 1 at create, one more for each rename or
    /// archive. A rename or an archive names the revision it read.
    pub revision: u64,
}

/// The most Projects in one [`ProjectsPage`].
pub const PROJECTS_PAGE_MAX: usize = 100;

/// One page of the caller's Projects, in id order (S1 member 2). A page
/// never holds a Project of another record scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectsPage {
    /// The page's Projects, in id order.
    pub projects: crate::ident::BoundedVec<ProjectView, PROJECTS_PAGE_MAX>,
    /// The Project id to ask after for the next page; absent on the last
    /// page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<ProjectId>,
    /// Whether the list is whole: true only on the last page.
    pub complete: bool,
}

/// A Project mutation by a principal that is not a person: only the owner
/// creates, renames or archives the Work Project; no agent does
/// (VIBE-3729 D5).
pub const PROJECT_OWNER_ONLY: &str = "project_owner_only";
/// A create while the scope holds an active Project: personal 0.7 holds
/// one Work Project (Master §4.1). The reason names the active one.
pub const PROJECT_EXISTS: &str = "project_exists";
/// A rename or archive of an archived Project, or a task that names an
/// archived Project.
pub const PROJECT_ARCHIVED: &str = "project_archived";
/// A task names a Project its record scope does not hold. A read of such a
/// Project answers Work's `not_found`.
pub const PROJECT_NOT_FOUND: &str = "project_not_found";
/// A task revision that names another Project than the task's: no move
/// between Projects in 0.7 (VIBE-3729 D5).
pub const PROJECT_MOVE_NOT_SERVED: &str = "project_move_not_served";
/// A Project name that is not a project label
/// ([`crate::relay_documents::ProjectLabel`]); the service names the label
/// rule's own code as the detail.
pub const PROJECT_NAME_INVALID: &str = "project_name_invalid";

/// The verification of the candidate ended failed: the executor refused the
/// hand-over or reported a failure, or Work settled it failed itself
/// because no start was left that would be handed the check: its
/// hand-overs were spent, or a cancel was asked for one its executor no
/// longer held (VIBE-3375). One of [`VERIFICATION_ENDS`].
pub const VERIFICATION_FAILED: &str = "verification_failed";

/// The verification of the candidate was cancelled. One of
/// [`VERIFICATION_ENDS`].
pub const VERIFICATION_CANCELLED: &str = "verification_cancelled";

/// The verification of the candidate completed and its result carried no
/// verdict. One of [`VERIFICATION_ENDS`].
pub const VERIFICATION_WITHOUT_VERDICT: &str = "verification_without_verdict";

/// The verification of the candidate completed with a verdict that Work
/// refused to record (VIBE-3366): the result is kept on the attempt and is
/// never a verdict on the candidate. The cause is returned once, to the
/// call that met the refusal, and is not stored. One of
/// [`VERIFICATION_ENDS`].
pub const VERIFICATION_VERDICT_REFUSED: &str = "verification_verdict_refused";

/// How a verification can end without a verdict: the words Work's verdict
/// read carries in [`CandidateVerdict::unverified_reason`], beside no
/// verdict, once the candidate's verification attempt has settled
/// (VIBE-3357, VIBE-3366). A closed set of Work's own, in this order. A
/// surface prints from these constants and holds no literal of its own. The
/// executor's sentence is never one of them.
pub const VERIFICATION_ENDS: &[&str] = &[
    VERIFICATION_FAILED,
    VERIFICATION_CANCELLED,
    VERIFICATION_WITHOUT_VERDICT,
    VERIFICATION_VERDICT_REFUSED,
];

/// The candidate's verification attempt is recorded and handed to no
/// executor: nothing is running, and it starts when a session asks to
/// verify ([`WorkPort::offer_verification`]; VIBE-3404). One of
/// [`VERIFICATION_PENDING`]; not an end.
pub const VERIFICATION_RECORDED: &str = "verification_recorded";

/// The candidate's verification attempt is handed to an executor and has no
/// result recorded. The word says only what is recorded: Work cannot know
/// from its store whether the executor that took it is running, so no
/// surface may read it as "being checked". One of
/// [`VERIFICATION_PENDING`]; not an end.
pub const VERIFICATION_HANDED_OVER: &str = "verification_handed_over";

/// What Work's verdict read carries in
/// [`CandidateVerdict::unverified_reason`], beside no verdict, while the
/// candidate's verification attempt is not settled (VIBE-3404). A closed
/// set of Work's own, in this order, disjoint from [`VERIFICATION_ENDS`]: a
/// reader that waits for a verdict keeps waiting on these two and stops on
/// an end.
pub const VERIFICATION_PENDING: &[&str] = &[VERIFICATION_RECORDED, VERIFICATION_HANDED_OVER];

/// The reason of [`WorkError::Refused`] when an offer names another
/// candidate than the commission's current one
/// ([`WorkPort::offer_verification`]). The same word the disposition
/// refusals use for the same fact ([`DispositionRefusal::CandidateMismatch`]).
pub const OFFER_CANDIDATE_MISMATCH: &str = "candidate_mismatch";

/// The reason of [`WorkError::Refused`] when Work refuses a completed check's
/// verdict because it names a verifier other than the one the commission
/// sealed: hv-control's `Refusal::NotVerifier`, whose `reason()` is this word.
/// It is answered once, to the call that drives the check to its end
/// ([`WorkPort::status`]), and the attempt then reads the
/// `verification_verdict_refused` end (VERIFY-SAYS-REFUSED). Of the verdict's
/// Final refusals only this one and [`NOT_INDEPENDENT`] reach the wire as a
/// word; the others travel as typed variants ([`DispositionRefusal`],
/// [`CommissionRefusal`]) or as [`WorkError::NotFound`].
pub const NOT_VERIFIER: &str = "not_verifier";

/// The reason of [`WorkError::Refused`] when Work refuses a completed check's
/// verdict because its verifier is the candidate's producer: hv-control's
/// `Refusal::NotIndependent`, whose `reason()` is this word. Answered as
/// [`NOT_VERIFIER`] is.
pub const NOT_INDEPENDENT: &str = "not_independent";

/// The reason of [`WorkError::Refused`] when the asking session's executor
/// did not take the verification attempt an offer handed it
/// ([`WorkPort::offer_verification`]). One word of Work's own: the
/// executor's sentence is the executor's to give in its own process and
/// never crosses Work. The attempt is recorded again, handed to nobody, and
/// a later offer may hand it out.
pub const VERIFICATION_NOT_TAKEN: &str = "verification_not_taken";

/// The reason of [`WorkError::Refused`] when a call is made for an executor
/// that the holder of the Work store has no route to: a submission for a
/// session's executor, and an offer of a verification attempt to it
/// ([`WorkPort::offer_verification`]). Nothing was written. A holder's
/// routes are its process memory, so a holder that started again has none
/// until the session registers with it again.
pub const EXECUTOR_NOT_REGISTERED: &str = "executor_not_registered";

/// What an offer of a commission's verification attempt answered
/// ([`WorkPort::offer_verification`]; VIBE-3404). Each answer carries the
/// attempt's id, so nobody derives it a second time. A closed set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerificationOffer {
    /// The attempt is handed to the asking session's executor: by this
    /// offer, or by an earlier one to the same executor, which this offer
    /// handed the same attempt again. Under another session's store it
    /// means "placed in the asking executor's queue".
    Taken {
        /// The verification attempt.
        attempt: AttemptId,
    },
    /// The attempt is handed to another executor and is not settled. The
    /// caller waits on the verdict read.
    InFlight {
        /// The verification attempt.
        attempt: AttemptId,
    },
    /// The attempt is settled. The verdict read says how: a verdict, or one
    /// of [`VERIFICATION_ENDS`].
    Settled {
        /// The verification attempt.
        attempt: AttemptId,
    },
}

impl VerificationOffer {
    /// The verification attempt the offer answered for.
    #[must_use]
    pub fn attempt(&self) -> &AttemptId {
        match self {
            Self::Taken { attempt } | Self::InFlight { attempt } | Self::Settled { attempt } => {
                attempt
            }
        }
    }
}

/// What Work holds for a commission's current candidate: the verdict on it
/// and the receiver's disposition of it ([`WorkPort::verdict`]; E1b, agreed
/// with hypervibe-service). The field rules, which
/// [`CandidateVerdict::check`] holds a record to:
///
/// - "Current" means the latest candidate proposed within the commission.
///   A disposition settles the commission: a later candidate is a rework,
///   made under a new commission id ([`CommissionId`]).
/// - `verdict: None` reads "not run". It is never stored as a word: no
///   [`Outcome`] spells it.
/// - When a verdict is present, `verdict.candidate == candidate`.
/// - `unverified_reason` is present only when `verdict` is `None` or its
///   outcome is [`Outcome::Inconclusive`].
///   Beside no verdict, Work's read carries a sealed reason for a candidate
///   it recorded as unverifiable, one of [`VERIFICATION_PENDING`] while the
///   candidate's verification attempt is not settled, or one of
///   [`VERIFICATION_ENDS`] when it has ended without a verdict.
/// - `disposition: None` reads "awaiting acceptance"
///   ([`Disposition::reading_of`]). A present disposition names this
///   candidate, and an `Accepted` one stands only on a `pass`.
/// - `revision_of` names the commission this one revises, so the chain of
///   reworks is readable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateVerdict {
    /// The current candidate, by its digest: the latest one proposed within
    /// the commission.
    pub candidate: GitObjectId,
    /// The verdict on the candidate. `None` reads "not run".
    pub verdict: Option<Verdict>,
    /// Why the candidate has no verified result, for a person: only beside
    /// no verdict or an inconclusive one.
    pub unverified_reason: Option<ShortText>,
    /// The receiver's disposition of the candidate. `None` reads "awaiting
    /// acceptance"; a decision timeout leaves it `None` and the verdict
    /// unchanged. It never records an inconclusive verdict.
    pub disposition: Option<Disposition>,
    /// The decision request's expiry: the recorded `proposed_at_unix_ms`
    /// plus the `AcceptanceContract::decision_timeout_ms` sealed at admission.
    /// Work derives this value; it never stores a second expiry. The engine
    /// uses this same value for its decision request. `None` means the sealed
    /// contract has no decision timeout.
    #[serde(default)]
    pub decision_deadline_unix_ms: Option<u64>,
    /// The commission this one revises, for a rework.
    pub revision_of: Option<CommissionId>,
}

/// Why a [`CandidateVerdict`] breaks its field rules
/// ([`CandidateVerdict::check`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CandidateVerdictFault {
    /// The verdict binds another candidate.
    #[error("verdict_for_another_candidate")]
    VerdictForAnotherCandidate,
    /// An unverified reason beside a verdict that is not inconclusive.
    #[error("unverified_reason_with_a_result")]
    UnverifiedReasonWithAResult,
    /// The disposition names another candidate.
    #[error("disposition_for_another_candidate")]
    DispositionForAnotherCandidate,
    /// An `Accepted` disposition without a `pass` on the candidate.
    #[error("accepted_without_a_pass")]
    AcceptedWithoutAPass,
}

/// What [`admit_disposition`] decides for a disposition Work was asked to
/// record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispositionAdmission {
    /// Record it: it is the candidate's first disposition.
    Record,
}

impl CandidateVerdict {
    /// The verdict's outcome; `None` reads "not run".
    pub fn outcome(&self) -> Option<Outcome> {
        self.verdict.as_ref().map(|verdict| verdict.outcome)
    }

    /// Whether the receiver may accept the candidate: its verdict is a
    /// `pass` on this candidate. A verdict bound to another candidate,
    /// which breaks the field rules, admits nothing, so a record that
    /// drifted cannot open an acceptance. A rejection is open whatever the
    /// verdict. The Result card enables Accept on this alone.
    pub fn admits_acceptance(&self) -> bool {
        self.verdict.as_ref().is_some_and(|verdict| {
            verdict.candidate == self.candidate && verdict.outcome == Outcome::Pass
        })
    }

    /// Check the field rules (the type's documentation).
    pub fn check(&self) -> Result<(), CandidateVerdictFault> {
        if self
            .verdict
            .as_ref()
            .is_some_and(|verdict| verdict.candidate != self.candidate)
        {
            return Err(CandidateVerdictFault::VerdictForAnotherCandidate);
        }
        if self.unverified_reason.is_some()
            && self
                .outcome()
                .is_some_and(|outcome| outcome != Outcome::Inconclusive)
        {
            return Err(CandidateVerdictFault::UnverifiedReasonWithAResult);
        }
        if let Some(disposition) = &self.disposition {
            if *disposition.candidate() != self.candidate {
                return Err(CandidateVerdictFault::DispositionForAnotherCandidate);
            }
            if disposition.is_accepted() && !self.admits_acceptance() {
                return Err(CandidateVerdictFault::AcceptedWithoutAPass);
            }
        }
        Ok(())
    }
}

/// Judge a disposition Work was asked to record for a commission: the
/// rules of [`WorkPort::record_disposition`] in their order. The owner
/// first checks its scoped operation record for a replay, then checks the
/// commission's scope before calling this function. `current` is the
/// commission's current candidate (`None`
/// before the first one), `receiver` the receiver the commission names and
/// `principal` the caller's [`WorkScope::principal`]. `decision_expired` is
/// the owner's observation that the decision request expired. Work reads
/// its own clock once at first live execution and records that observation
/// with the operation. It never trusts a caller's time. Replay reads the
/// original operation, and recovery never evaluates a disposition (L24
/// rule 3). This pure function reads no clock.
///
/// 1. Operation replay answers the original scoped record without reading
///    the clock. A new operation id never replays a committed disposition;
///    it reaches the `already_decided` rule below.
/// 2. Scope and receiver: the owner refuses another scope as not found;
///    `not_receiver` means `disposition.receiver()` is not `receiver` exactly
///    (kind, id and organization), or `principal` is not `receiver`'s id.
/// 3. `candidate_mismatch`: it names another candidate than the current
///    one, an older one included; before the first candidate, every
///    disposition.
/// 4. `decision_expired`: the decision request expired. RKT-LN-12 refuses
///    stale answers, so expiry is checked before `already_decided` and
///    acceptance eligibility, after scope, receiver and candidate checks
///    have bound the answer to this decision. The identical repeat above
///    only reads a committed answer; it makes no new decision. Under
///    RCT-FR-68 expiry leaves the disposition `None` when undecided and
///    never changes the verdict or records an inconclusive one.
/// 5. `already_decided`: another disposition already stands.
/// 6. `not_passed`: an `Accepted` without a `pass` on the current
///    candidate ([`CandidateVerdict::admits_acceptance`]): a `pass` bound to
///    another candidate, as a record that breaks the field rules would
///    hold, is not one. A rejection is allowed whatever the verdict.
pub fn admit_disposition(
    current: Option<&CandidateVerdict>,
    receiver: &PrincipalRef,
    principal: &str,
    disposition: &Disposition,
    decision_expired: bool,
) -> Result<DispositionAdmission, DispositionRefusal> {
    if disposition.receiver() != receiver || principal != receiver.id.as_str() {
        return Err(DispositionRefusal::NotReceiver);
    }
    let Some(current) = current else {
        return Err(DispositionRefusal::CandidateMismatch);
    };
    if *disposition.candidate() != current.candidate {
        return Err(DispositionRefusal::CandidateMismatch);
    }
    if decision_expired {
        return Err(DispositionRefusal::DecisionExpired);
    }
    if current.disposition.is_some() {
        return Err(DispositionRefusal::AlreadyDecided);
    }
    if disposition.is_accepted() && !current.admits_acceptance() {
        return Err(DispositionRefusal::NotPassed);
    }
    Ok(DispositionAdmission::Record)
}

wire_enum! {
    /// Why Work refuses to record a disposition
    /// ([`WorkPort::record_disposition`]; the E1b refusal reasons from
    /// hypervibe-service, accepted). Nothing is recorded on a refusal.
    pub enum DispositionRefusal {
        /// The disposition names another candidate than the commission's
        /// current one, an older candidate included.
        CandidateMismatch = "candidate_mismatch",
        /// The disposition's receiver is not the commission's named
        /// receiver exactly (kind, id and organization), or the caller's
        /// principal is not that receiver.
        NotReceiver = "not_receiver",
        /// An `Accepted` disposition without a `pass` on that candidate.
        NotPassed = "not_passed",
        /// The decision request expired: a new disposition is stale
        /// (RKT-LN-12). Expiry records no disposition and changes no
        /// verdict (RCT-FR-68).
        DecisionExpired = "decision_expired",
        /// Another disposition already stands.
        AlreadyDecided = "already_decided",
    }
}

wire_enum! {
    /// Why Work refuses a run attempt's record for a commission it holds in
    /// the caller's scope ([`WorkPort::record_inference`] and
    /// [`WorkPort::begin_run_attempt`]; the E1b follow-up the coordinator
    /// ruled). It travels as [`WorkError::Commission`]. Nothing is recorded
    /// on a refusal, and the engine sends no model call.
    pub enum CommissionRefusal {
        /// Work holds the commission but has not admitted it: its admission
        /// is pending or was refused, so it has no run attempt.
        NotAdmitted = "commission_not_admitted",
        /// The commission is finished: a disposition stands on its current
        /// candidate. A disposition settles a commission
        /// ([`CandidateVerdict`]), and a rework runs under a new
        /// [`CommissionId`].
        Closed = "commission_closed",
        /// The run attempt already has a recorded ending, and this is a new
        /// operation ([`WorkPort::end_run_attempt`]): an ending is recorded
        /// once, and only its own operation replays it.
        AlreadyEnded = "already_ended",
    }
}

wire_enum! {
    /// How a run attempt ended, recorded by the session that ran it when
    /// its turn ends (HV-02, VIBE-3084; [`WorkPort::end_run_attempt`]). A
    /// killed run records nothing; the next resume's settlement records
    /// `lost`. The run receipt reads the recorded word.
    pub enum RunAttemptEnding {
        /// The turn finished.
        Completed = "completed",
        /// The turn ended on an error.
        Failed = "failed",
        /// A person or the host cancelled the run.
        Cancelled = "cancelled",
        /// The run's deadline passed.
        TimedOut = "timed_out",
        /// The run stopped without ending, as the next resume found it.
        Lost = "lost",
    }
}

/// The Work port (decision A21). Every call is synchronous and returns at
/// once; the engine polls [`WorkPort::status`] instead of waiting.
pub trait WorkPort {
    /// Record a candidate and schedule its verification in one commit.
    /// The caller must be the full principal of its completed producing attempt.
    /// Repeating the same attempt and digest returns the original result without
    /// scheduling. The first recorded Git ref remains pinned, even if a repeat
    /// supplies another ref naming that digest.
    /// Another candidate while any verification is open or the current candidate
    /// is pending is refused with `candidate_pending`. This preserves the current
    /// evidence and prevents concurrent verification after an early rejection. Missing sealed inputs record an unverifiable candidate.
    fn propose(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        candidate: CandidateRef,
    ) -> Result<Proposed, WorkError>;

    /// Seal a new commission. A revision mints a new id and records the prior
    /// id in `revision_of`; it never edits the prior commission in place.
    /// The same operation and payload return the same id without new work.
    /// Another payload is [`WorkError::Conflicting`]. A closed prior is
    /// [`CommissionRefusal::Closed`], an unknown prior is
    /// [`CommissionRefusal::NotAdmitted`], both in [`WorkError::Commission`].
    /// A foreign scope or prior is [`WorkError::NotFound`].
    /// [`WorkPort::commission`] remains the read of the sealed spec.
    fn admit(
        &mut self,
        scope: &WorkScope,
        admission: CommissionAdmission,
    ) -> Result<CommissionId, WorkError>;

    /// Submit one attempt. Submission is idempotent by the scope, the
    /// operation id and the canonical payload: the arguments digest and the
    /// effect digest.
    ///
    /// * A retry with the same scope, operation id and digests returns the
    ///   original [`AttemptId`] and runs nothing again, whatever generation
    ///   sent it.
    /// * The same scope and operation id with other digests is
    ///   [`WorkError::Conflicting`]; nothing runs, and the original record
    ///   stands.
    /// * An operation id another scope holds is [`WorkError::NotFound`];
    ///   nothing runs and nothing of the other record is shown.
    ///
    /// A transport timeout is not a refusal: the caller asks
    /// [`WorkPort::lookup`] under the same operation id.
    fn submit(&mut self, spec: AttemptSpec) -> Result<AttemptId, WorkError>;

    /// What Work knows of `operation` in `scope`, valid before the caller
    /// holds an attempt id (the acknowledgement may have been lost). An
    /// operation id this scope never submitted, and one another scope
    /// holds, are both [`WorkError::NotFound`], so the answer leaks nothing.
    /// A missing entry in a local cache is never proof that the effect did
    /// not happen: an owner that cannot say answers
    /// [`Lookup::Indeterminate`].
    fn lookup(&mut self, scope: &WorkScope, operation: &OperationId) -> Result<Lookup, WorkError>;

    /// Read the sealed commission in the authenticated session scope.
    /// Unknown commissions and commissions outside that scope both answer
    /// [`WorkError::NotFound`]: the one way to say "not there". A commission
    /// that exists but is not runnable yet answers its `state`. Reading
    /// changes no record.
    fn commission(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
    ) -> Result<CommissionView, WorkError>;

    /// Send a control to a submitted attempt.
    fn control(&mut self, attempt: &AttemptId, control: AttemptControl) -> Result<(), WorkError>;

    /// Read an attempt's status.
    fn status(&mut self, attempt: &AttemptId) -> Result<AttemptStatus, WorkError>;

    /// The current candidate of `commission` in `scope`, with its recorded
    /// verdict and the receiver's disposition ([`CandidateVerdict`], whose
    /// documentation holds the field rules). `Ok(None)` means no candidate
    /// yet; a candidate without a completed typed verification reads
    /// `verdict: None`, and an accepted disposition without a typed verdict
    /// refuses `verdict_unrecorded`. A legacy verification record without
    /// that typed verdict uses the same refusal; Work never invents the case,
    /// base, or executor evidence. An unknown
    /// commission, and one another scope holds, are both
    /// [`WorkError::NotFound`], so the answer leaks nothing (the rule of
    /// [`WorkPort::lookup`]).
    fn verdict(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
    ) -> Result<Option<CandidateVerdict>, WorkError>;

    /// Offer the verification attempt of `commission`'s current candidate
    /// to the calling session's executor (VIBE-3404). Proposing a candidate
    /// records its verification attempt and hands it to nobody; the session
    /// that asks to verify gets it through this call. The executor is named
    /// by the host from the calling session, as for a submission: a request
    /// never names one.
    ///
    /// The checks, in this order, each before anything is written:
    ///
    /// * Scope: an unknown commission, and one another scope or principal
    ///   holds, are [`WorkError::NotFound`], so the answer leaks nothing
    ///   (the rule of [`WorkPort::lookup`]).
    /// * Candidate: no candidate proposed yet, and a candidate with no
    ///   verification attempt on record, are [`WorkError::NotFound`].
    ///   `candidate` must be the commission's current candidate; another
    ///   digest is [`WorkError::Refused`] with [`OFFER_CANDIDATE_MISMATCH`].
    ///   A candidate Work recorded as unverifiable is [`WorkError::Refused`]
    ///   with its sealed reason ([`UnverifiableReason`]'s word), as the
    ///   verdict read gives it.
    /// * The attempt's state decides the answer ([`VerificationOffer`]):
    ///   recorded and handed to nobody, it is handed to the asking executor
    ///   (`taken`); handed to the asking executor already, it is handed the
    ///   same attempt again and what the executor does with it is the
    ///   executor's (`taken`), except that an attempt a cancel is asked for
    ///   is never handed again; handed to another executor, nothing is done
    ///   (`in_flight`); settled, nothing is done (`settled`).
    ///
    /// The offer never makes an attempt and never rewrites the recorded
    /// specification. An executor that does not take the attempt does not
    /// settle it: the attempt is recorded again, handed to nobody, and the
    /// call answers [`WorkError::Refused`] with [`VERIFICATION_NOT_TAKEN`].
    /// A store that cannot answer is [`WorkError::Unavailable`], and so are
    /// a hand-over that got no answer (nothing says the executor has the
    /// attempt; a later offer finds out) and an attempt its executor holds
    /// under another specification. An asking executor the holder has no
    /// route to is [`WorkError::Refused`] with [`EXECUTOR_NOT_REGISTERED`],
    /// as a submission for it is.
    fn offer_verification(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        candidate: &GitObjectId,
    ) -> Result<VerificationOffer, WorkError>;

    /// Record the receiver's disposition of `commission`'s current
    /// candidate, and answer the record that stands.
    ///
    /// * Operation replay answers the original scoped record without a
    ///   clock read or a new evaluation.
    /// * Scope and receiver: an unknown commission, and one another scope
    ///   holds, are [`WorkError::NotFound`].
    /// * `not_receiver`: `disposition.receiver()` must equal the
    ///   commission's named receiver exactly (kind, id and organization),
    ///   AND `scope.principal` must equal that receiver's id.
    /// * `candidate_mismatch`: the disposition names another candidate than
    ///   the current one; an older candidate, after a newer one was
    ///   proposed, included. Before the first candidate, every disposition
    ///   is refused so.
    /// * `decision_expired`: the decision request expired, so a new answer
    ///   is stale (RKT-LN-12), after the scope and candidate checks and
    ///   before `already_decided` and `not_passed`. Work compares its own
    ///   clock with [`CandidateVerdict::decision_deadline_unix_ms`], derived
    ///   from the recorded proposal time and the sealed acceptance timeout.
    ///   No sealed timeout means no expiry. Work reads its clock once at
    ///   first live execution and records the observation with the operation.
    ///   A caller's time is never trusted. An identical repeat reads the
    ///   original record; recovery never evaluates a disposition (L24 rule 3).
    /// * `already_decided`: a different disposition already stands. Where
    ///   the receiver answered (`answered_via`) is part of the disposition:
    ///   the same decision answered on another surface is a different
    ///   disposition, and only an identical repeat replays.
    /// * `not_passed`: applies to `Accepted` only, without a `pass` on
    ///   that candidate. A rejection is allowed whatever the verdict.
    ///
    /// Each refusal is [`WorkError::Disposition`], names the first rule
    /// broken in this order ([`admit_disposition`]) and records
    /// nothing. A timeout records nothing: a receiver who does not decide
    /// leaves the disposition `None`, and nothing decides in their place.
    /// The verdict stays unchanged, never set to inconclusive by a decision
    /// timeout (RCT-FR-68).
    /// A rejection that asks for a revision leads to a new commission id
    /// ([`CommissionId`]).
    fn record_disposition(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        operation: &OperationId,
        disposition: Disposition,
    ) -> Result<Disposition, WorkError>;

    /// List `operation`, the operation id of one model call the engine
    /// minted under `commission`, on the commission's current run attempt,
    /// before the engine sends the call. The call carries ids only: no
    /// prompt, no model, no content and no number. The run receipt joins
    /// inference facts to run attempts on this operation id (R5).
    ///
    /// A run attempt is one numbered try of a commission's run. Admission
    /// starts the first and [`WorkPort::begin_run_attempt`] each next one;
    /// the number is Work's and crosses no port. A run attempt lists the
    /// operation ids of its model calls and of the tool attempts Work
    /// linked to the commission while it was current (a Work owner links a
    /// submission to the commission it runs under; [`AttemptSpec`] names
    /// none). The rules, in their order:
    ///
    /// * An unknown commission, and one another scope holds, are
    ///   [`WorkError::NotFound`], before any other rule.
    /// * Idempotent by operation id: an identical repeat (the same scope,
    ///   commission and operation id) answers `Ok` and records nothing. The
    ///   id stays on the run attempt that first listed it, after a later
    ///   run attempt began too, and whatever the commission's state now.
    /// * Each operation id is listed in exactly one run attempt:
    ///   - re-recording a tool attempt's own operation id, a tool attempt
    ///     Work linked to this commission, is a no-op `Ok`: it is listed
    ///     already, and it is not listed again as a model call;
    ///   - the same id under another commission is
    ///     [`WorkError::Conflicting`], and so is an id that names another
    ///     Work operation: a tool attempt linked to another commission or
    ///     to none, or the start of a run attempt. An operation id names
    ///     one Work operation in its scope, so [`WorkPort::submit`] under a
    ///     model call's id or a start's id is `Conflicting` too;
    ///   - an operation id another scope holds is [`WorkError::NotFound`],
    ///     so nothing of the other record shows (the rule of
    ///     [`WorkPort::submit`]).
    /// * [`WorkError::Commission`] with [`CommissionRefusal::NotAdmitted`]
    ///   for a commission Work holds but has not admitted, and with
    ///   [`CommissionRefusal::Closed`] for a finished one.
    ///
    /// Every refusal records nothing.
    ///
    /// FAIL CLOSED. The engine calls this when it mints a model call under
    /// a commission, after journaling the call's operation intent and
    /// before sending it, and never for a call outside a commission. It
    /// sends the call only on `Ok`. On any error,
    /// [`WorkError::Unavailable`] included, the call is NOT sent and the
    /// turn surfaces a typed error; the engine never waits for Work and
    /// never sends a model call whose record failed. Because the record
    /// comes before the send, a crash between the two still lists the call;
    /// with no usage fact, its cost reads unknown, never zero.
    fn record_inference(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        operation: &OperationId,
    ) -> Result<(), WorkError>;

    /// Start the next run attempt of `commission`: the current one ends and
    /// keeps every record, and the model calls recorded and the tool
    /// attempts linked afterwards are listed on the new one. It returns no
    /// number: the run attempt's number is Work's.
    ///
    /// The engine calls it on recovery under a commission, before any new
    /// model call, with an operation id minted for that recovery (S5) and
    /// journaled before the call, so a crash before the answer sends the
    /// same id again. The rules, in their order:
    ///
    /// * An unknown commission, and one another scope holds, are
    ///   [`WorkError::NotFound`], before any other rule.
    /// * Idempotent by operation id: an identical repeat (the same scope,
    ///   commission and operation id) answers `Ok` and starts none, after a
    ///   later run attempt began too.
    /// * The operation id names this start only: an id that names another
    ///   Work operation (a model call's record, a tool attempt or another
    ///   commission's start) is [`WorkError::Conflicting`], and one another
    ///   scope holds is [`WorkError::NotFound`].
    /// * [`WorkError::Commission`] with [`CommissionRefusal::NotAdmitted`]
    ///   or [`CommissionRefusal::Closed`], as for
    ///   [`WorkPort::record_inference`].
    ///
    /// Every refusal starts nothing. FAIL CLOSED: on any error, the engine
    /// sends no model call under the commission and surfaces a typed error.
    fn begin_run_attempt(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        operation: &OperationId,
    ) -> Result<(), WorkError>;

    /// Record how the run attempt that `begun_by` began under `commission`
    /// ended, and answer the ending that stands (HV-02, VIBE-3084). The
    /// session that ran it calls this when its turn ends; Work writes the
    /// ending and its `work.run_attempt.ended` fact in one unit.
    ///
    /// * `begun_by` is an operation id the caller sent: for a commission's
    ///   first attempt, the operation id of its admission
    ///   ([`CommissionAdmission::operation_id`]); for every later attempt,
    ///   the `operation` of the [`WorkPort::begin_run_attempt`] that began
    ///   it.
    /// * Operation replay (rule 1, as for dispositions): `operation` that
    ///   recorded this ending answers it again with no new write; with
    ///   another ending it is [`WorkError::Conflicting`].
    /// * Scope: an unknown commission or attempt, one another scope holds,
    ///   and an attempt another native session ran are [`WorkError::NotFound`].
    /// * `already_ended` ([`CommissionRefusal::AlreadyEnded`]): a new
    ///   operation on an attempt that has an ending. Content never stands in
    ///   for the operation.
    ///
    /// A refusal records nothing. The default answers
    /// [`WorkError::Unavailable`], so a port that does not record endings
    /// fails closed; Work's owner implements it.
    fn end_run_attempt(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        begun_by: &OperationId,
        operation: &OperationId,
        ending: RunAttemptEnding,
    ) -> Result<RunAttemptEnding, WorkError> {
        let _ = (scope, commission, begun_by, operation, ending);
        Err(WorkError::Unavailable)
    }

    /// Whether the last call on this port was sent and its answer was not
    /// read.
    ///
    /// `true` says: the last call on this port went out whole to the Work
    /// store's keeper, and no answer came that says what the keeper did.
    /// The call may have been applied. Such an end is "not known", never
    /// "not done": a caller reads this before it tells a person that
    /// nothing was recorded, and before it calls again. The call itself
    /// answered [`WorkError::Unavailable`].
    ///
    /// The answer is of the last call alone: it is reset at the start of
    /// the next call on the same port, and a call that was never sent
    /// answers `false`.
    ///
    /// The default answers `false`: a port that reaches its Work in its own
    /// process has no call that is sent and not answered. A port that
    /// carries its calls to another process answers from its own mark.
    fn last_call_ended_unanswered(&self) -> bool {
        false
    }

    /// One page of the tasks the caller's record scope holds, in task id
    /// order, after `after` (a task id of that same scope, from the last
    /// page's [`TasksPage::next`]). The owner reads them through its
    /// scope index and never reads another scope's record: a task of
    /// another scope is not in the page and is never named.
    ///
    /// # Errors
    ///
    /// The default answers [`WorkError::Unavailable`], so a port that does
    /// not serve the list fails closed; Work's owner implements it.
    fn tasks(&mut self, scope: &WorkScope, after: Option<&Id>) -> Result<TasksPage, WorkError> {
        let _ = (scope, after);
        Err(WorkError::Unavailable)
    }

    /// One task's whole record in the caller's record scope, read at one
    /// cut of Work's store (row 4, `command.work.show`): asked by its task,
    /// or by one of its commissions. Writes nothing.
    ///
    /// # Errors
    ///
    /// [`WorkError::NotFound`] for an unknown task or commission, and for
    /// one of another scope, with no word of it; a refusal by
    /// [`TASK_RECORD_UNFIT`] when a stored member is over its bound or not
    /// a contract value. The default answers [`WorkError::Unavailable`], so
    /// a port that does not serve the show fails closed; Work's owner
    /// implements it.
    fn task(
        &mut self,
        scope: &WorkScope,
        request: &WorkShowRequest,
    ) -> Result<TaskView, WorkError> {
        let _ = (scope, request);
        Err(WorkError::Unavailable)
    }

    /// Cancel one run of a commission of `scope` (`hyper work cancel
    /// <run>`; the cancel row): a Cancel of each of its tool attempts that
    /// is not settled, the run ended Cancelled, and the receipt. A run that
    /// had ended answers its ending with `already` and nothing is written.
    ///
    /// # Errors
    ///
    /// [`WorkError::NotFound`] for an unknown commission or run, and for
    /// one of another scope; a refusal by [`NO_RUNNING_RUN`] when the
    /// request names no run and none is running. The default answers
    /// [`WorkError::Unavailable`], so a port that does not serve the cancel
    /// fails closed; Work's owner implements it.
    fn cancel_run(
        &mut self,
        scope: &WorkScope,
        request: &WorkCancelRequest,
    ) -> Result<RunCancelReceipt, WorkError> {
        let _ = (scope, request);
        Err(WorkError::Unavailable)
    }
}

/// The most tasks in one [`TasksPage`].
pub const TASKS_PAGE_MAX: usize = 100;

wire_enum! {
    /// A task's stage, the closed set of Work's one stage table (hv-control
    /// `work::stage`): a reading of Work's records, never a stored word. The
    /// last two keys are planned and read only: Work writes neither yet.
    pub enum TaskStageKey {
        /// Nothing admitted yet.
        Backlog = "backlog",
        /// Admitted, with no candidate waiting for its receiver.
        InProgress = "in_progress",
        /// A candidate waits for its receiver's disposition.
        InReview = "in_review",
        /// Its receiver accepted the exact candidate.
        Done = "done",
        /// Planned, reader side only: the task was cancelled. Work writes
        /// neither planned key yet (MA-0016 section 3.3); a reader draws it
        /// when a later writer does.
        Cancelled = "cancelled",
        /// Planned, reader side only: the task duplicates another. Work
        /// writes neither planned key yet (MA-0016 section 3.3).
        Duplicate = "duplicate",
    }
}

/// One task of a [`TasksPage`]: what `hyper work list` prints. A member Work
/// does not hold for the task is left out, never `null`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSummary {
    /// The task id.
    pub task: Id,
    /// Its record scope, byte for byte the key Work compares.
    pub scope: Id,
    /// Its TaskSpec revision.
    pub revision: u64,
    /// Its stage; absent when its open commission could not be read. No
    /// stage is guessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<TaskStageKey>,
    /// Its outcome, as its TaskSpec states it (Work's admission bounds it to
    /// a short text).
    pub outcome: ShortText,
    /// Its open commission, when one is open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_commission: Option<CommissionId>,
    /// The Work Project its TaskSpec names as its one accounting Project
    /// (Master section 4.1), when it names one. Absent is its one spelling.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub project: Option<ProjectId>,
    /// The newest run's ending, when that run ended with one recorded:
    /// absent while a run is live or none ran. A reader draws it beside the
    /// stage ("Last run cancelled · nothing running", the coordinator's
    /// ruling of 30 Nov 2026 on the cancel row), so a stage never reads as
    /// live work. Absent is its one spelling.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub last_run: Option<RunAttemptEnding>,
}

/// One page of [`WorkPort::tasks`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TasksPage {
    /// The page's tasks, in task id order.
    pub tasks: crate::ident::BoundedVec<TaskSummary, TASKS_PAGE_MAX>,
    /// The task id to ask after for the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<Id>,
    /// Whether the list is whole: true only when the owner's scope index
    /// records that it covers every task, and this is the last page. A
    /// short page never reads as whole on its own.
    pub complete: bool,
    /// The serving owner's clock, in Unix milliseconds, when this page's
    /// one read was taken (C3.1, the workspace track's work-view read): the
    /// read basis a person sees beside the page. It is the source's time and
    /// is shown as such. A reader takes a page's age on its own clock, from
    /// when it received the answer, never by subtracting this from its own
    /// clock. Absent, never `null`, from a writer that does not stamp it: the
    /// reader then shows the age as unknown, never as fresh.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub read_at_unix_ms: Option<u64>,
}
