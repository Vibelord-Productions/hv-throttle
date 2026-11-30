//! The Work socket documents: one request and one reply per
//! [`WorkPort`](super::WorkPort) method, plus `workspace/enroll` and the two
//! execution hand-over calls (`work/execution_claim` and
//! `work/execution_report`, which carry the hop's documents of
//! `ports::execution::handoff` unchanged), as the serving session's socket
//! carries them (D1 = option B, J13 row 16). This
//! module is feature-free: hv-node and hypervibe-service (B2.3) consume the
//! documents from here, and `rocket.app/1` binds them to its method table
//! behind `conv-rocket-app` (`conversation::rocket_app::work`), which is the
//! only part thrown away at the hv-node cutover.
//!
//! Work is authenticated by the serving session's Unix peer credentials. A
//! request therefore carries the native session id, but never a principal.
//! The holder fills [`WorkScope::principal`](super::WorkScope::principal)
//! from the admitted peer before it calls the Work port.

use std::fmt;
use std::marker::PhantomData;

use serde::de::Visitor;
use serde::{Deserialize, Deserializer, Serialize};

use crate::eval::Disposition;
use crate::ident::{Generation, Id, OperationId, ShortText};
use crate::ports::capability::DescriptorRef;
use crate::ports::checkout::GitObjectId;
use crate::ports::execution::handoff::{
    ClaimRefusal, ClaimRequest, ClaimResponse, Report, ReportAck,
};
use crate::ports::identity::NativeSessionId;
use crate::ports::work::{
    AttemptControl, AttemptId, AttemptPayload, AttemptSpec, AttemptStatus, CandidateRef,
    CandidateVerdict, CommissionAdmission, CommissionId, CommissionView, Lookup, ProjectId,
    Proposed, RunAttemptEnding, VerificationOffer, WorkError,
};
use crate::tools::effect::ExecutionContext;
use crate::tools::footprint::RequestFootprint;
use crate::tools::secret::SecretRef;
use crate::workspace::WorkspaceEnrollment;

/// The authenticated session portion of a Work request. Principal is
/// deliberately absent: the holder takes it from the Unix peer credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkScopeRequest {
    /// The native Rocket! session served by the socket.
    pub session: NativeSessionId,
}

/// An attempt specification with the principal removed from its scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptSpecRequest {
    pub operation_id: OperationId,
    pub session: NativeSessionId,
    pub generation: Generation,
    pub thread: Id,
    pub turn: Id,
    pub call_id: String,
    pub tool: String,
    pub command: String,
    pub cwd: Option<String>,
    #[serde(default)]
    pub descriptor: Option<DescriptorRef>,
    #[serde(default)]
    pub payload: Option<AttemptPayload>,
    #[serde(default)]
    pub footprint: Option<RequestFootprint>,
    #[serde(default)]
    pub arguments_digest: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub context: Option<ExecutionContext>,
    #[serde(default)]
    pub env_refs: Vec<SecretRef>,
    #[serde(default)]
    pub credential_refs: Vec<SecretRef>,
    #[serde(default)]
    pub effect_digest: Option<String>,
    #[serde(default)]
    pub approval: Option<crate::ports::work::ApprovalRef>,
    #[serde(default)]
    pub policy_revision: Option<u64>,
    #[serde(default)]
    pub inline_output_max_bytes: Option<u64>,
}

impl AttemptSpecRequest {
    /// Add the authenticated principal and produce the port's exact spec.
    pub fn into_port(self, principal: String) -> AttemptSpec {
        AttemptSpec {
            operation_id: self.operation_id,
            scope: crate::ports::work::WorkScope {
                principal,
                session: self.session,
            },
            generation: self.generation,
            thread: self.thread,
            turn: self.turn,
            call_id: self.call_id,
            tool: self.tool,
            command: self.command,
            cwd: self.cwd,
            descriptor: self.descriptor,
            payload: self.payload,
            footprint: self.footprint,
            arguments_digest: self.arguments_digest,
            context: self.context,
            env_refs: self.env_refs,
            credential_refs: self.credential_refs,
            effect_digest: self.effect_digest,
            approval: self.approval,
            policy_revision: self.policy_revision,
            inline_output_max_bytes: self.inline_output_max_bytes,
        }
    }

    /// Project a port spec without exposing its principal.
    pub fn from_port(spec: &AttemptSpec) -> Self {
        Self {
            operation_id: spec.operation_id.clone(),
            session: spec.scope.session.clone(),
            generation: spec.generation,
            thread: spec.thread.clone(),
            turn: spec.turn.clone(),
            call_id: spec.call_id.clone(),
            tool: spec.tool.clone(),
            command: spec.command.clone(),
            cwd: spec.cwd.clone(),
            descriptor: spec.descriptor.clone(),
            payload: spec.payload.clone(),
            footprint: spec.footprint.clone(),
            arguments_digest: spec.arguments_digest.clone(),
            context: spec.context.clone(),
            env_refs: spec.env_refs.clone(),
            credential_refs: spec.credential_refs.clone(),
            effect_digest: spec.effect_digest.clone(),
            approval: spec.approval.clone(),
            policy_revision: spec.policy_revision,
            inline_output_max_bytes: spec.inline_output_max_bytes,
        }
    }
}

/// The name the three members below are read under: the `value` and the
/// `error` of a [`WorkReply`], and the `control` of a [`WorkControlRequest`].
///
/// `rocket.app/1` reads every enum from a string
/// (`conversation::rocket_app::strict`). [`AttemptStatus`], [`Lookup`],
/// [`WorkError`] and [`AttemptControl`] write a variant that holds data as a
/// one-member object, so the session protocol could not read a finished
/// status, an admitted lookup, a refusal with its reason or an elicitation
/// answer (VIBE-3192). The strict view knows this name and reads the enum of
/// a value so named as a string or as such an object. The bytes on the wire
/// stay as every holder has written them, and no value is buffered.
///
/// The name is private to this crate and reaches one enum, the member's
/// own. An enum nested inside these members that the strict view reads stays
/// refused in the object form. The claim answer ([`ClaimAnswer`]) and the hop
/// documents it carries are objects tagged by `kind` in the object itself;
/// serde reads the content of such an object after its tag, outside the
/// strict view (the second limit that module names), so the status and the
/// control inside a claim item or a report read as the hop writes them. The
/// Work documents take adjacent tags at 1.1 (VIBE-3082), which ends this.
pub(crate) const OBJECT_ENUM: &str = "$hv-contracts/work/object-enum";

/// Read one member under [`OBJECT_ENUM`].
///
/// Every reader the Work documents meet hands a named value on unchanged
/// (serde_json's bytes, text and values, and the strict view over them), so
/// outside `rocket.app/1` the member reads as serde alone reads it.
pub(crate) fn object_enum<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserializer.deserialize_newtype_struct(OBJECT_ENUM, Named(PhantomData))
}

/// Hands the named value's deserializer on to the member's own type.
struct Named<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for Named<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a member of a Work document")
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, deserializer: D) -> Result<T, D::Error> {
        T::deserialize(deserializer)
    }
}

macro_rules! request {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name { $(pub $field: $ty,)* }
    };
}

request!(WorkProposeRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
    candidate: CandidateRef,
});
request!(WorkAdmitRequest {
    scope: WorkScopeRequest,
    admission: CommissionAdmission,
});
request!(WorkSubmitRequest {
    spec: AttemptSpecRequest
});
request!(WorkLookupRequest {
    scope: WorkScopeRequest,
    operation: OperationId,
});
request!(WorkCommissionViewRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
});
// One page of `WorkPort::tasks`: the tasks of the caller's record scope
// after `after`. The service fills the scope from the admitted caller and
// takes none from the request, so the document carries no scope and no
// session (hypervibe-service's R3; integration's condition 3). It is decoded
// by the service's `command.work.list` handler; no session socket method
// carries it, so no older holder ever meets it. (The `request!` macro takes
// no attributes, so this is a plain comment.)
// `project`, when present, asks only that Work Project's tasks (S1); absent
// is its one spelling, so a request written before it encodes unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkTasksRequest {
    pub after: Option<Id>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub project: Option<ProjectId>,
}

/// `command.work.project.create` (S1 member 2): the owner creates the
/// scope's Work Project. The operation id is the command's own; the scope
/// and the principal are the admitted caller's, never the request's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkProjectCreateRequest {
    /// The Project's name: a project label, strict on the wire; whoever
    /// takes a person's typed name calls `ProjectLabel::admit` before sending.
    pub name: crate::relay_documents::ProjectLabel,
}

/// `command.work.project.rename` (S1 member 2): a new name at the next
/// revision; the id never changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkProjectRenameRequest {
    /// The Project.
    pub project: ProjectId,
    /// The revision the caller read; another answers `revision_conflict`.
    pub revision: u64,
    /// The new name: a project label, strict on the wire.
    pub name: crate::relay_documents::ProjectLabel,
}

/// `command.work.project.archive` (S1 member 2): the Project reads
/// archived at the next revision; nothing is deleted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkProjectArchiveRequest {
    /// The Project.
    pub project: ProjectId,
    /// The revision the caller read; another answers `revision_conflict`.
    pub revision: u64,
}

/// `command.work.project.show` (S1 member 2): one Project of the caller's
/// record scope. A Project of another scope answers `not_found`, as one
/// that does not exist does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkProjectShowRequest {
    /// The Project.
    pub project: ProjectId,
}

/// `command.work.project.list` (S1 member 2): one page of the caller's
/// Projects after `after`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkProjectsRequest {
    /// The last Project id of the page before; absent for the first page.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub after: Option<ProjectId>,
}

/// A control for a submitted attempt. `control` is read under the
/// crate's object-enum name: an elicitation answer is a one-member object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkControlRequest {
    pub attempt: AttemptId,
    #[serde(deserialize_with = "object_enum")]
    pub control: AttemptControl,
}

request!(WorkStatusRequest { attempt: AttemptId });
request!(WorkVerdictRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
});
request!(WorkOfferVerificationRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
    candidate: GitObjectId,
});
request!(WorkRecordDispositionRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
    operation: OperationId,
    disposition: Disposition,
});
request!(WorkRecordInferenceRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
    operation: OperationId,
});
request!(WorkBeginRunAttemptRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
    operation: OperationId,
});
// The ending of a run attempt (`WorkPort::end_run_attempt`): the port
// method's own arguments, the principal from the peer as for the rest. It is
// a document of the service's command socket only (the arguments of
// `action.work.port.end-run-attempt`; cutover member (a2), integration's yes
// and the coordinator's admission of 19 November 2026) and NOT a variant of
// `WorkRequest`: the bridge's protocol gains no word, and the routed road
// keeps `Unavailable` for this method. A plain comment: `request!` takes no
// attributes, as its siblings carry none.
request!(WorkEndRunAttemptRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
    begun_by: OperationId,
    operation: OperationId,
    ending: RunAttemptEnding,
});
// A commission's stored record by its id, with no session named
// (`action.work.commission-record.read`; cutover member (a2), the
// coordinator's "action 4"): a session-less verify begins with it. A document
// of the service's command socket only, no variant of `WorkRequest`. A plain
// comment: `request!` takes no attributes.
request!(WorkCommissionRecordReadRequest {
    commission: CommissionId
});

/// The answer of a commission record read: the record's scope and nothing
/// more, which is all the engine's `scope_and_caller` takes of the record.
/// The service answers it only to a principal the record names (its opener,
/// its receiver or its verifier); which of them the peer is, is no member:
/// each later call is judged by the peer's principal at that call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkCommissionRecord {
    /// The record's scope, as Work stored it at admission.
    pub scope: ShortText,
}

request!(WorkExecutionClaimRequest {
    request: ClaimRequest
});
request!(WorkExecutionReportRequest { report: Report });
request!(WorkspaceEnrollRequest {
    enrollment: WorkspaceEnrollment,
});

/// What the holder answers `work/execution_claim`: the hop contract's
/// response or its refusal. The hop's transport "carries one or the other"
/// (`ports::execution::handoff`); on this socket `kind` says which. Both
/// documents are the hop's own, unchanged. A holder whose store cannot answer
/// now sends neither: the reply is the envelope's `unavailable`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClaimAnswer {
    /// The claim was served.
    Claimed {
        /// The hop's claim response.
        response: ClaimResponse,
    },
    /// The claim was refused.
    Refused {
        /// The hop's claim refusal.
        refusal: ClaimRefusal,
    },
}

/// The result of an idempotent workspace enrollment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceEnrollAnswer {
    /// Whether the record created a workspace or replayed an existing one.
    pub created: bool,
    /// The enrolled workspace id.
    pub workspace_id: Id,
}

/// The answer envelope for every Work method. A refusal is carried as the
/// exact `WorkError`; transport faults are mapped to `Unavailable`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    deny_unknown_fields,
    bound(deserialize = "T: Deserialize<'de>")
)]
pub enum WorkReply<T> {
    /// The Work owner committed or read the value.
    #[serde(rename = "ok")]
    Ok {
        /// The exact WorkPort answer, read under the crate's object-enum name.
        #[serde(deserialize_with = "object_enum")]
        value: T,
    },
    /// The Work owner refused or could not answer.
    #[serde(rename = "error")]
    Error {
        /// The exact WorkPort refusal, read under the crate's object-enum name.
        #[serde(deserialize_with = "object_enum")]
        error: WorkError,
    },
}

impl<T> WorkReply<T> {
    /// Convert a port result into the wire reply without changing its
    /// refusal word.
    pub fn from_result(result: Result<T, WorkError>) -> Self {
        match result {
            Ok(value) => Self::Ok { value },
            Err(error) => Self::Error { error },
        }
    }
}

pub type WorkProposeReply = WorkReply<Proposed>;
pub type WorkAdmitReply = WorkReply<CommissionId>;
pub type WorkSubmitReply = WorkReply<AttemptId>;
pub type WorkLookupReply = WorkReply<Lookup>;
pub type WorkCommissionViewReply = WorkReply<CommissionView>;
pub type WorkControlReply = WorkReply<()>;
pub type WorkStatusReply = WorkReply<AttemptStatus>;
pub type WorkVerdictReply = WorkReply<Option<CandidateVerdict>>;
pub type WorkOfferVerificationReply = WorkReply<VerificationOffer>;
pub type WorkRecordDispositionReply = WorkReply<Disposition>;
pub type WorkRecordInferenceReply = WorkReply<()>;
pub type WorkBeginRunAttemptReply = WorkReply<()>;
pub type WorkEndRunAttemptReply = WorkReply<RunAttemptEnding>;
pub type WorkCommissionRecordReadReply = WorkReply<WorkCommissionRecord>;
pub type WorkExecutionClaimReply = WorkReply<ClaimAnswer>;
pub type WorkExecutionReportReply = WorkReply<ReportAck>;
pub type WorkspaceEnrollReply = WorkReply<WorkspaceEnrollAnswer>;
/// `command.work.show`'s answer (row 4).
pub type WorkShowReply = WorkReply<crate::ports::work::TaskView>;

/// `action.work.cancel`'s answer (the cancel row).
pub type WorkCancelReply = WorkReply<crate::ports::work::RunCancelReceipt>;

/// The wire-level request family. This is useful to the holder before it
/// dispatches to the method-specific JSON-RPC variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "body", deny_unknown_fields)]
pub enum WorkRequest {
    #[serde(rename = "work/propose")]
    Propose(WorkProposeRequest),
    #[serde(rename = "work/admit")]
    Admit(Box<WorkAdmitRequest>),
    #[serde(rename = "work/submit")]
    Submit(Box<WorkSubmitRequest>),
    #[serde(rename = "work/lookup")]
    Lookup(WorkLookupRequest),
    #[serde(rename = "work/commission_view")]
    CommissionView(WorkCommissionViewRequest),
    #[serde(rename = "work/control")]
    Control(WorkControlRequest),
    #[serde(rename = "work/status")]
    Status(WorkStatusRequest),
    #[serde(rename = "work/verdict")]
    Verdict(WorkVerdictRequest),
    #[serde(rename = "work/offer_verification")]
    OfferVerification(WorkOfferVerificationRequest),
    #[serde(rename = "work/record_disposition")]
    RecordDisposition(WorkRecordDispositionRequest),
    #[serde(rename = "work/record_inference")]
    RecordInference(WorkRecordInferenceRequest),
    #[serde(rename = "work/begin_run_attempt")]
    BeginRunAttempt(WorkBeginRunAttemptRequest),
    #[serde(rename = "work/execution_claim")]
    ExecutionClaim(WorkExecutionClaimRequest),
    #[serde(rename = "work/execution_report")]
    ExecutionReport(Box<WorkExecutionReportRequest>),
    #[serde(rename = "workspace/enroll")]
    WorkspaceEnroll(WorkspaceEnrollRequest),
}

/// A small helper used by the holder to enforce that a scope belongs to the
/// socket's session. It does not compare principal text from the request,
/// because no request type has such a member.
pub fn scope_for(scope: WorkScopeRequest, principal: String) -> crate::ports::work::WorkScope {
    crate::ports::work::WorkScope {
        principal,
        session: scope.session,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ident::OperationId;

    fn session() -> NativeSessionId {
        NativeSessionId::parse("rk_01JC3X9V8Q7M5N4P2R1T0W6YZA").expect("fixture session id")
    }

    /// The documents round-trip through serde alone, with no `rocket.app/1`
    /// codec and no feature: what hv-node and hypervibe-service consume.
    #[test]
    fn the_work_documents_round_trip_without_the_session_protocol() {
        let request = WorkRequest::Lookup(WorkLookupRequest {
            scope: WorkScopeRequest { session: session() },
            operation: OperationId::from_fields(1, 1, 1),
        });
        let bytes = serde_json::to_vec(&request).expect("encode");
        let text = String::from_utf8(bytes.clone()).expect("json");
        assert!(
            text.contains("\"method\":\"work/lookup\""),
            "OBSERVED {text}; EXPECTED the request tagged work/lookup"
        );
        assert!(
            !text.contains("principal"),
            "OBSERVED a principal member in {text}; EXPECTED none: the holder takes it from the peer"
        );
        let decoded: WorkRequest = serde_json::from_slice(&bytes).expect("decode");
        assert_eq!(decoded, request);

        let reply: WorkLookupReply = WorkReply::from_result(Err(WorkError::NotFound));
        let bytes = serde_json::to_vec(&reply).expect("encode reply");
        let decoded: WorkLookupReply = serde_json::from_slice(&bytes).expect("decode reply");
        assert_eq!(decoded, reply);
    }

    /// A principal member is refused by name by the document itself.
    #[test]
    fn a_principal_member_is_refused_by_the_document() {
        let bytes = br#"{"method":"work/lookup","body":{"scope":{"session":"rk_01JC3X9V8Q7M5N4P2R1T0W6YZA","principal":"local:1000"},"operation":"00000000-0000-7001-8000-000000000001"}}"#;
        let error = serde_json::from_slice::<WorkRequest>(bytes).expect_err("principal refused");
        let text = error.to_string();
        assert!(
            text.contains("principal"),
            "OBSERVED {text}; EXPECTED the refusal to name the principal member"
        );
    }
    /// The ending's document as recorded: the service's command socket's
    /// arguments for `action.work.port.end-run-attempt`.
    const END_RUN_ATTEMPT: &str = r#"{"scope":{"session":"rk_01JC3X9V8Q7M5N4P2R1T0W6YZA"},"commission":"commission-1","begun_by":"00000000-0000-7001-8000-000000000001","operation":"00000000-0000-7001-8000-000000000002","ending":"completed"}"#;

    /// The recorded ending decodes to the port method's own arguments and
    /// encodes back to the same bytes; its reply round-trips.
    #[test]
    fn the_end_run_attempt_document_reads_its_recorded_form() {
        let request: WorkEndRunAttemptRequest =
            serde_json::from_str(END_RUN_ATTEMPT).expect("the recorded ending decodes");
        assert_eq!(request.scope.session, session());
        assert_eq!(request.commission.as_str(), "commission-1");
        assert_eq!(
            request.begun_by.as_str(),
            "00000000-0000-7001-8000-000000000001"
        );
        assert_eq!(
            request.operation.as_str(),
            "00000000-0000-7001-8000-000000000002"
        );
        assert_eq!(request.ending, RunAttemptEnding::Completed);
        assert_eq!(
            serde_json::to_string(&request).expect("encode"),
            END_RUN_ATTEMPT,
            "the document encodes back to its recorded bytes"
        );
        let reply: WorkEndRunAttemptReply = WorkReply::from_result(Ok(RunAttemptEnding::Completed));
        let bytes = serde_json::to_string(&reply).expect("encode reply");
        assert_eq!(bytes, r#"{"kind":"ok","body":{"value":"completed"}}"#);
        let back: WorkEndRunAttemptReply = serde_json::from_str(&bytes).expect("decode reply");
        assert_eq!(back, reply);
        let refused: WorkEndRunAttemptReply = WorkReply::from_result(Err(WorkError::Commission(
            super::super::CommissionRefusal::AlreadyEnded,
        )));
        let back: WorkEndRunAttemptReply =
            serde_json::from_slice(&serde_json::to_vec(&refused).expect("encode")).expect("decode");
        assert_eq!(back, refused);
    }

    /// As strict as its siblings: an unknown member, a missing member and a
    /// principal member are each refused by the document.
    #[test]
    fn the_end_run_attempt_document_is_closed_and_complete() {
        let unknown = END_RUN_ATTEMPT.replacen("\"ending\"", "\"extra\":true,\"ending\"", 1);
        let text = serde_json::from_str::<WorkEndRunAttemptRequest>(&unknown)
            .expect_err("an unknown member is refused")
            .to_string();
        assert!(text.contains("unknown field `extra`"), "OBSERVED {text}");
        let missing = END_RUN_ATTEMPT.replacen(",\"ending\":\"completed\"", "", 1);
        let text = serde_json::from_str::<WorkEndRunAttemptRequest>(&missing)
            .expect_err("a missing member is refused")
            .to_string();
        assert!(text.contains("missing field `ending`"), "OBSERVED {text}");
        let principal = END_RUN_ATTEMPT.replacen(
            "\"session\":\"rk_01JC3X9V8Q7M5N4P2R1T0W6YZA\"",
            "\"session\":\"rk_01JC3X9V8Q7M5N4P2R1T0W6YZA\",\"principal\":\"local:1000\"",
            1,
        );
        let text = serde_json::from_str::<WorkEndRunAttemptRequest>(&principal)
            .expect_err("a principal member is refused")
            .to_string();
        assert!(text.contains("principal"), "OBSERVED {text}");
    }

    /// The bridge's request family gains no word: the ending is not a
    /// `WorkRequest` (the freeze; integration's custody of 19 November 2026).
    #[test]
    fn the_end_run_attempt_is_no_word_of_the_bridges_request_family() {
        let tagged = format!(r#"{{"method":"work/end_run_attempt","body":{END_RUN_ATTEMPT}}}"#);
        assert!(
            serde_json::from_str::<WorkRequest>(&tagged).is_err(),
            "OBSERVED work/end_run_attempt read as a WorkRequest; EXPECTED no such variant"
        );
    }
    /// The commission record read as recorded, and its answer.
    const COMMISSION_RECORD_READ: &str = r#"{"commission":"commission-1"}"#;
    const COMMISSION_RECORD: &str = r#"{"kind":"ok","body":{"value":{"scope":"org-1"}}}"#;

    /// The recorded read and its recorded answer decode and encode back to
    /// their bytes; the answer is the record's scope alone.
    #[test]
    fn the_commission_record_read_reads_its_recorded_form() {
        let request: WorkCommissionRecordReadRequest =
            serde_json::from_str(COMMISSION_RECORD_READ).expect("the recorded read decodes");
        assert_eq!(request.commission.as_str(), "commission-1");
        assert_eq!(
            serde_json::to_string(&request).expect("encode"),
            COMMISSION_RECORD_READ
        );
        let reply: WorkCommissionRecordReadReply =
            serde_json::from_str(COMMISSION_RECORD).expect("the recorded answer decodes");
        assert_eq!(
            reply,
            WorkReply::Ok {
                value: WorkCommissionRecord {
                    scope: ShortText::new("org-1").expect("scope")
                }
            }
        );
        assert_eq!(
            serde_json::to_string(&reply).expect("encode reply"),
            COMMISSION_RECORD
        );
    }

    /// As strict as its siblings: an unknown member, a missing member, and an
    /// answer member beyond the scope are each refused.
    #[test]
    fn the_commission_record_documents_are_closed_and_complete() {
        let text = serde_json::from_str::<WorkCommissionRecordReadRequest>(
            r#"{"commission":"commission-1","scope":{"session":"rk_01JC3X9V8Q7M5N4P2R1T0W6YZA"}}"#,
        )
        .expect_err("an unknown member is refused")
        .to_string();
        assert!(text.contains("unknown field `scope`"), "OBSERVED {text}");
        let text = serde_json::from_str::<WorkCommissionRecordReadRequest>("{}")
            .expect_err("a missing member is refused")
            .to_string();
        assert!(
            text.contains("missing field `commission`"),
            "OBSERVED {text}"
        );
        let text = serde_json::from_str::<WorkCommissionRecordReadReply>(
            r#"{"kind":"ok","body":{"value":{"scope":"org-1","receiver":"local:1000"}}}"#,
        )
        .expect_err("an answer member beyond the scope is refused")
        .to_string();
        assert!(text.contains("unknown field `receiver`"), "OBSERVED {text}");
    }

    /// The bridge's request family gains no word for the read either.
    #[test]
    fn the_commission_record_read_is_no_word_of_the_bridges_request_family() {
        let tagged = format!(
            r#"{{"method":"work/commission_record_read","body":{COMMISSION_RECORD_READ}}}"#
        );
        assert!(
            serde_json::from_str::<WorkRequest>(&tagged).is_err(),
            "OBSERVED work/commission_record_read read as a WorkRequest; EXPECTED no such variant"
        );
    }

    #[test]
    fn the_task_list_documents_refuse_an_over_long_id_and_an_unknown_stage() {
        // Mutation that must make this red (integration's ask, 21 Nov): a
        // bare string on the wire, so an over-long id or a fifth stage word
        // decodes instead of refusing.
        let long = "t".repeat(crate::ident::ID_MAX_BYTES + 1);
        let request = serde_json::json!({ "after": long });
        assert!(
            serde_json::from_value::<WorkTasksRequest>(request).is_err(),
            "EXPECTED an over-long cursor to refuse"
        );
        let good = serde_json::json!({
            "task": "task-1",
            "scope": "org-1",
            "revision": 1,
            "stage": "in_review",
            "outcome": "an outcome",
        });
        let summary: crate::ports::work::TaskSummary =
            serde_json::from_value(good.clone()).expect("a well-formed summary");
        assert_eq!(
            summary.stage,
            Some(crate::ports::work::TaskStageKey::InReview)
        );
        let mut fifth = good.clone();
        fifth["stage"] = serde_json::json!("blocked");
        assert!(
            serde_json::from_value::<crate::ports::work::TaskSummary>(fifth).is_err(),
            "EXPECTED a stage outside the table to refuse"
        );
        let mut long_task = good;
        long_task["task"] = serde_json::json!(long);
        assert!(
            serde_json::from_value::<crate::ports::work::TaskSummary>(long_task).is_err(),
            "EXPECTED an over-long task id to refuse"
        );
    }

    #[test]
    fn the_task_record_unfit_word_is_pinned_letter_for_letter() {
        // Mutation that must make this red (row 4, integration's change 9):
        // any one character of the constant changed. Each host matches the
        // word as a code.
        assert_eq!(
            crate::ports::work::TASK_RECORD_UNFIT,
            "task_record_unfit",
            "EXPECTED the wire word letter for letter"
        );
        let reply: WorkShowReply = WorkReply::from_result(Err(WorkError::Refused {
            reason: format!(
                "{}: the stored criteria of task \"task-1\"",
                crate::ports::work::TASK_RECORD_UNFIT
            ),
        }));
        let text = serde_json::to_string(&reply).expect("encode");
        assert_eq!(
            text,
            r#"{"kind":"error","body":{"error":{"refused":{"reason":"task_record_unfit: the stored criteria of task \"task-1\""}}}}"#,
            "EXPECTED the refusal to cross the wire beginning with the pinned word"
        );
        let decoded: WorkShowReply = serde_json::from_str(&text).expect("decode");
        assert_eq!(decoded, reply);
    }

    #[test]
    fn the_task_list_record_unfit_word_is_pinned_letter_for_letter() {
        // Mutation that must make this red (integration's ruling, 21 Nov
        // 2026): any one character of the constant changed. The browser's
        // Work area, the terminal and the phone match this word as a code;
        // a respelt constant would still pass every test that names it only
        // through `TASK_LIST_RECORD_UNFIT`.
        assert_eq!(
            crate::ports::work::TASK_LIST_RECORD_UNFIT,
            "task_list_record_unfit",
            "EXPECTED the wire word letter for letter"
        );

        let reply: WorkReply<crate::ports::work::TasksPage> =
            WorkReply::from_result(Err(WorkError::Refused {
                reason: format!(
                    "{}: the stored scope of task \"task-1\" is not a contract value",
                    crate::ports::work::TASK_LIST_RECORD_UNFIT
                ),
            }));
        let text = serde_json::to_string(&reply).expect("encode");
        assert_eq!(
            text,
            r#"{"kind":"error","body":{"error":{"refused":{"reason":"task_list_record_unfit: the stored scope of task \"task-1\" is not a contract value"}}}}"#,
            "EXPECTED the refusal to cross the wire beginning with the pinned word"
        );
        let decoded: WorkReply<crate::ports::work::TasksPage> =
            serde_json::from_str(&text).expect("decode");
        assert_eq!(decoded, reply);
    }
}
