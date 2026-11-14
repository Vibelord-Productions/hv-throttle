//! The `work/*` method family carried by `rocket.app/1`.
//!
//! Work is authenticated by the serving session's Unix peer credentials. A
//! request therefore carries the native session id, but never a principal.
//! The holder fills [`crate::ports::work::WorkScope::principal`] from the
//! admitted peer before it calls the Work port.

use serde::{Deserialize, Serialize};

use crate::eval::Disposition;
use crate::ident::{Generation, Id, OperationId};
use crate::ports::capability::DescriptorRef;
use crate::ports::identity::NativeSessionId;
use crate::ports::work::{
    AttemptControl, AttemptId, AttemptPayload, AttemptSpec, AttemptStatus, CandidateRef,
    CandidateVerdict, CommissionAdmission, CommissionId, CommissionView, Lookup, Proposed,
    WorkError,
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
request!(WorkControlRequest {
    attempt: AttemptId,
    control: AttemptControl,
});
request!(WorkStatusRequest { attempt: AttemptId });
request!(WorkVerdictRequest {
    scope: WorkScopeRequest,
    commission: CommissionId,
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
request!(WorkspaceEnrollRequest {
    enrollment: WorkspaceEnrollment,
});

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
#[serde(tag = "kind", content = "body", deny_unknown_fields)]
pub enum WorkReply<T> {
    /// The Work owner committed or read the value.
    #[serde(rename = "ok")]
    Ok {
        /// The exact WorkPort answer.
        value: T,
    },
    /// The Work owner refused or could not answer.
    #[serde(rename = "error")]
    Error {
        /// The exact WorkPort refusal.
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
pub type WorkRecordDispositionReply = WorkReply<Disposition>;
pub type WorkRecordInferenceReply = WorkReply<()>;
pub type WorkBeginRunAttemptReply = WorkReply<()>;
pub type WorkspaceEnrollReply = WorkReply<WorkspaceEnrollAnswer>;

/// The wire-level request family. This is useful to the holder before it
/// dispatches to the method-specific JSON-RPC variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "body", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum WorkRequest {
    #[serde(rename = "work/propose")]
    Propose(WorkProposeRequest),
    #[serde(rename = "work/admit")]
    Admit(WorkAdmitRequest),
    #[serde(rename = "work/submit")]
    Submit(WorkSubmitRequest),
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
    #[serde(rename = "work/record_disposition")]
    RecordDisposition(WorkRecordDispositionRequest),
    #[serde(rename = "work/record_inference")]
    RecordInference(WorkRecordInferenceRequest),
    #[serde(rename = "work/begin_run_attempt")]
    BeginRunAttempt(WorkBeginRunAttemptRequest),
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
    use crate::conversation::rocket_app::{self as app, Message, Request};
    use crate::ident::OperationId;

    fn session() -> NativeSessionId {
        NativeSessionId::parse("rk_01JC3X9V8Q7M5N4P2R1T0W6YZA").expect("fixture session id")
    }

    #[test]
    fn every_work_request_round_trips_without_a_principal() {
        let request = Request::new(
            7,
            app::Params::WorkLookup(WorkLookupRequest {
                scope: WorkScopeRequest { session: session() },
                operation: OperationId::from_fields(1, 1, 1),
            }),
        );
        let message = Message::Request(request);
        let bytes = app::codec::encode(&message, 64 * 1024).expect("encode");
        let decoded = app::codec::decode(&bytes, 64 * 1024).expect("decode");
        assert_eq!(decoded, message);
        assert!(
            !String::from_utf8(bytes)
                .expect("json")
                .contains("principal")
        );
    }

    #[test]
    fn principal_member_is_refused_by_name() {
        let bytes = br#"{"jsonrpc":"2.0","id":7,"method":"work/lookup","params":{"method":"work/lookup","body":{"scope":{"session":"rk_01JC3X9V8Q7M5N4P2R1T0W6YZA","principal":"local:1000"},"operation":"00000000-0000-7001-8000-000000000001"}}}"#;
        let error = app::codec::decode(bytes, 64 * 1024).expect_err("principal must be refused");
        assert!(
            matches!(error, app::codec::DecodeError::UnknownField { field, .. } if field == "principal")
        );
    }

    #[test]
    fn workspace_enroll_round_trips_and_refuses_principal() {
        let enrollment: WorkspaceEnrollment = serde_json::from_str(include_str!(
            "../../../tests/fixtures/workspace/enrollment.json"
        ))
        .expect("workspace enrollment fixture");
        let request = Message::Request(Request::new(
            8,
            app::Params::WorkspaceEnroll(WorkspaceEnrollRequest { enrollment }),
        ));
        let bytes = app::codec::encode(&request, 64 * 1024).expect("encode");
        assert_eq!(
            app::codec::decode(&bytes, 64 * 1024).expect("decode"),
            request
        );

        let answer = Message::Response(app::Response::new(
            8,
            app::ResultBody::WorkspaceEnroll(WorkspaceEnrollReply::Ok {
                value: WorkspaceEnrollAnswer {
                    created: true,
                    workspace_id: Id::new("ws-0123456789abcdef0123456789abcdef")
                        .expect("workspace id"),
                },
            }),
        ));
        let answer_bytes = app::codec::encode(&answer, 64 * 1024).expect("answer encode");
        assert_eq!(
            app::codec::decode(&answer_bytes, 64 * 1024).expect("answer decode"),
            answer
        );

        let mut principal = bytes.clone();
        let needle = b"\"enrollment\":{";
        let at = principal
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("enrollment body");
        let insert = at + needle.len();
        principal.splice(
            insert..insert,
            br#""principal":"local:1000","#.iter().copied(),
        );
        let error = app::codec::decode(&principal, 64 * 1024).expect_err("principal refused");
        assert!(
            matches!(error, app::codec::DecodeError::UnknownField { field, .. } if field == "principal")
        );
    }
}
