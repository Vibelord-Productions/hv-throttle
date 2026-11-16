//! The Work socket documents: one request and one reply per
//! [`WorkPort`](super::WorkPort) method, plus `workspace/enroll`, as the
//! serving session's socket carries them (D1 = option B, J13 row 16). This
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

use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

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

/// Read one member through a buffered value and decode it with its own
/// type afterwards.
///
/// `rocket.app/1` reads every enum from a string
/// (`conversation::rocket_app::strict`). [`AttemptStatus`], [`Lookup`],
/// [`WorkError`] and [`AttemptControl`] write a variant that holds data as a
/// one-member object, so the session protocol could not read a finished
/// status, an admitted lookup, a refusal with its reason or an elicitation
/// answer (VIBE-3192). The bytes on the wire stay as every holder has
/// written them; only this read changes.
///
/// The member's own type still refuses an unknown member, a missing member,
/// an unknown variant and a value over its bound, and [`Buffer`] refuses a
/// duplicated member. The buffer holds no more than the frame the codec
/// already bounded. Two shapes the strict view refuses are read inside
/// these members, as they are inside a body that precedes its tag: a struct
/// written as an array, and a value-free variant written as a one-member
/// object. The Work documents take adjacent tags at 1.1 (VIBE-3082), which
/// ends this.
///
/// No crate of the workspace turns on serde_json's `arbitrary_precision`.
/// If one ever does, every number in these members reaches the buffer as a
/// tagged object, and the completed-status pin, which carries an exit code
/// and a duration, goes red: that is the alarm it is there to raise.
fn buffered<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let Buffer(value) = Buffer::deserialize(deserializer)?;
    T::deserialize(value).map_err(de::Error::custom)
}

/// A JSON value as it was read, with a duplicated member refused the way
/// the typed decode refuses one.
struct Buffer(Value);

impl<'de> Deserialize<'de> for Buffer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(BufferVisitor)
    }
}

struct BufferVisitor;

impl<'de> Visitor<'de> for BufferVisitor {
    type Value = Buffer;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Buffer, E> {
        Ok(Buffer(Value::Bool(value)))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Buffer, E> {
        Ok(Buffer(Value::from(value)))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Buffer, E> {
        Ok(Buffer(Value::from(value)))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Buffer, E> {
        Ok(Buffer(Value::from(value)))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Buffer, E> {
        Ok(Buffer(Value::String(value.to_owned())))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Buffer, E> {
        Ok(Buffer(Value::String(value)))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Buffer, E> {
        Ok(Buffer(Value::Null))
    }

    fn visit_none<E: de::Error>(self) -> Result<Buffer, E> {
        Ok(Buffer(Value::Null))
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Buffer, D::Error> {
        Buffer::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Buffer, A::Error> {
        let mut items = Vec::new();
        while let Some(Buffer(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Buffer(Value::Array(items)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Buffer, A::Error> {
        let mut members = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if members.contains_key(&key) {
                return Err(de::Error::custom(format_args!("duplicate field `{key}`")));
            }
            let Buffer(value) = map.next_value()?;
            members.insert(key, value);
        }
        Ok(Buffer(Value::Object(members)))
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

/// A control for a submitted attempt. `control` is read through a buffered
/// value: an elicitation answer is a one-member object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkControlRequest {
    pub attempt: AttemptId,
    #[serde(deserialize_with = "buffered")]
    pub control: AttemptControl,
}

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
#[serde(
    tag = "kind",
    content = "body",
    deny_unknown_fields,
    bound(deserialize = "T: DeserializeOwned")
)]
pub enum WorkReply<T> {
    /// The Work owner committed or read the value.
    #[serde(rename = "ok")]
    Ok {
        /// The exact WorkPort answer, read through a buffered value.
        #[serde(deserialize_with = "buffered")]
        value: T,
    },
    /// The Work owner refused or could not answer.
    #[serde(rename = "error")]
    Error {
        /// The exact WorkPort refusal, read through a buffered value.
        #[serde(deserialize_with = "buffered")]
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
}
