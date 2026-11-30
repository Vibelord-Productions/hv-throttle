//! The task view's schema exports (row 4): the JSON Schema of [`TaskView`]
//! and of [`WorkShowRequest`], built with the shared helpers and exported to
//! `crates/hv-contracts/schema/work-task-view/` (bless with
//! `HV_SCHEMA_BLESS=1` or `HV_SCHEMA_OUT=<dir>` in a managed job, never by
//! hand; `tests/work_task_view.rs` regenerates and compares the export).
//!
//! The schemas of the shared member types (a principal, a session id, a
//! verdict's outcome, a reject reason, a budget, a deadline) are written
//! here as plain functions, not as `WireSchema` impls: those types' impls
//! live behind the `conv-rocket-app` feature, and a second impl here would
//! collide with them when the feature is on. Each function states the same
//! shape as the type's own decoder.

use serde_json::{Value, json};

use super::task_view::{
    BLOCKED_REASON_SHOWN_MAX_BYTES, BlockedView, CALL_ID_SHOWN_MAX_BYTES, CANDIDATES_SHOWN_MAX,
    CHANGED_FILES_SHOWN_MAX, COMMAND_SHOWN_MAX_BYTES, COMMISSIONS_SHOWN_MAX, CRITERIA_SHOWN_MAX,
    CWD_SHOWN_MAX_BYTES, CandidateView, ChangedFile, DispositionView, OUTCOME_SHOWN_MAX_BYTES,
    PATH_SHOWN_MAX_BYTES, REJECT_TEXT_SHOWN_MAX_BYTES, RUNS_SHOWN_MAX, RejectView, RunView,
    TOOL_ATTEMPTS_SHOWN_MAX, TOOL_SHOWN_MAX_BYTES, TaskCommission, TaskPart, TaskView,
    ToolAttemptState, ToolAttemptView, UNKNOWN_MAX, UnknownEffect, UnknownKind, VerdictView,
    VerificationWord, WorkShowRequest,
};
use super::{CommissionId, CommissionState, RunAttemptEnding, TaskStageKey};
use crate::eval::{DispositionWord, Outcome, RejectCategory};
use crate::ident::{BoundedVec, Digest, EncodedText, Id, Opaque, OperationId};
use crate::identity::PrincipalKind;
use crate::ports::checkout::GitObjectId;
use crate::run_receipt::AttemptState;
use crate::schema::{
    WireDocument, WireSchema, enum_schema, object, optional, optional_schema, required,
    required_schema,
};

/// The export's folder under `schema/`, and under `HV_SCHEMA_OUT`.
pub const EXPORT_DIR: &str = "work-task-view";

/// A principal reference: its kind, id and org.
fn principal() -> Value {
    let kinds: Vec<Value> = PrincipalKind::ALL
        .iter()
        .map(|kind| Value::from(kind.as_str()))
        .collect();
    object(vec![
        required_schema("kind", json!({ "type": "string", "enum": kinds })),
        required::<Id>("id"),
        required::<Id>("org"),
    ])
}

/// A verdict's technical outcome, in wire order.
fn outcome() -> Value {
    let names: Vec<Value> = Outcome::ALL
        .iter()
        .map(|outcome| Value::from(outcome.as_str()))
        .collect();
    json!({ "type": "string", "enum": names })
}

impl WireSchema for RejectView {
    fn schema() -> Value {
        let names: Vec<Value> = RejectCategory::ALL
            .iter()
            .map(|category| Value::from(category.as_str()))
            .collect();
        object(vec![
            required_schema("category", json!({ "type": "string", "enum": names })),
            optional::<EncodedText<REJECT_TEXT_SHOWN_MAX_BYTES>>("text"),
            required::<bool>("text_complete"),
        ])
    }
}

/// A commission budget, in micro-dollars of inference.
fn budget() -> Value {
    object(vec![required_schema(
        "inference_micro_usd",
        json!({ "type": "integer", "minimum": 1 }),
    )])
}

/// A commission deadline, in minutes.
fn deadline() -> Value {
    object(vec![required_schema(
        "minutes",
        json!({ "type": "integer", "minimum": 1, "maximum": u32::MAX }),
    )])
}

impl WireSchema for VerificationWord {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

impl WireSchema for ToolAttemptState {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

impl WireSchema for UnknownKind {
    fn schema() -> Value {
        enum_schema::<Self>()
    }
}

impl WireSchema for TaskPart {
    fn schema() -> Value {
        object(vec![
            required::<Id>("task"),
            required::<Id>("scope"),
            required::<u64>("revision"),
            optional::<TaskStageKey>("stage"),
            required::<EncodedText<OUTCOME_SHOWN_MAX_BYTES>>("outcome"),
            required::<BoundedVec<EncodedText<OUTCOME_SHOWN_MAX_BYTES>, CRITERIA_SHOWN_MAX>>(
                "criteria",
            ),
            required_schema("receiver", principal()),
            required_schema("verifier", principal()),
            required_schema("created_by", principal()),
            optional_schema("budget", budget()),
            optional_schema("deadline", deadline()),
        ])
    }
}

impl WireSchema for BlockedView {
    fn schema() -> Value {
        object(vec![
            required_schema("by", principal()),
            required::<EncodedText<BLOCKED_REASON_SHOWN_MAX_BYTES>>("reason"),
        ])
    }
}

impl WireSchema for VerdictView {
    fn schema() -> Value {
        object(vec![
            required::<Id>("case"),
            required_schema("outcome", outcome()),
            required::<GitObjectId>("base"),
            required_schema("verifier", principal()),
        ])
    }
}

impl WireSchema for DispositionView {
    fn schema() -> Value {
        object(vec![
            required_schema("kind", enum_schema::<DispositionWord>()),
            required_schema("receiver", principal()),
            optional::<RejectView>("reason"),
        ])
    }
}

impl WireSchema for CandidateView {
    fn schema() -> Value {
        object(vec![
            required::<Id>("attempt"),
            required::<GitObjectId>("digest"),
            required_schema("proposed_by", principal()),
            optional::<u64>("proposed_at_unix_ms"),
            optional::<VerdictView>("verdict"),
            optional::<VerificationWord>("verification"),
            optional::<DispositionView>("disposition"),
        ])
    }
}

impl WireSchema for RunView {
    fn schema() -> Value {
        object(vec![
            required::<u32>("number"),
            required_schema("state", enum_schema::<AttemptState>()),
            optional::<Opaque>("session"),
            required::<OperationId>("started_by"),
            optional_schema("started_by_principal", principal()),
            optional::<u64>("started_at_unix_ms"),
            optional::<u64>("ended_unix_ms"),
            optional_schema("ending", enum_schema::<RunAttemptEnding>()),
        ])
    }
}

impl WireSchema for ChangedFile {
    fn schema() -> Value {
        object(vec![
            required::<EncodedText<PATH_SHOWN_MAX_BYTES>>("path"),
            optional::<Digest>("before"),
            optional::<Digest>("after"),
        ])
    }
}

impl WireSchema for ToolAttemptView {
    fn schema() -> Value {
        object(vec![
            required::<Id>("attempt"),
            required::<OperationId>("operation"),
            required::<u32>("run"),
            required::<EncodedText<TOOL_SHOWN_MAX_BYTES>>("tool"),
            required::<EncodedText<COMMAND_SHOWN_MAX_BYTES>>("command"),
            required::<bool>("command_complete"),
            optional::<EncodedText<CWD_SHOWN_MAX_BYTES>>("cwd"),
            required::<Id>("thread"),
            required::<Id>("turn"),
            required::<EncodedText<CALL_ID_SHOWN_MAX_BYTES>>("call_id"),
            required::<ToolAttemptState>("state"),
            optional::<i64>("exit_code"),
            optional::<Id>("failure_code"),
            required::<BoundedVec<ChangedFile, CHANGED_FILES_SHOWN_MAX>>("changed_files"),
            required::<u32>("changed_total"),
            optional::<u64>("submitted_at_unix_ms"),
            optional::<u64>("taken_at_unix_ms"),
            optional::<u64>("settled_at_unix_ms"),
            required_schema("caller", principal()),
            required::<bool>("cancel_requested"),
        ])
    }
}

impl WireSchema for TaskCommission {
    fn schema() -> Value {
        object(vec![
            required::<CommissionId>("commission"),
            required_schema("state", enum_schema::<CommissionState>()),
            optional::<CommissionId>("revision_of"),
            required::<u64>("spec_revision"),
            required_schema("opened_by", principal()),
            required::<EncodedText<OUTCOME_SHOWN_MAX_BYTES>>("outcome"),
            optional::<Id>("repository"),
            optional::<u64>("admitted_at_unix_ms"),
            optional::<BlockedView>("blocked"),
            required::<BoundedVec<CandidateView, CANDIDATES_SHOWN_MAX>>("candidates"),
            required::<bool>("candidates_complete"),
            required::<BoundedVec<RunView, RUNS_SHOWN_MAX>>("runs"),
            required::<u32>("runs_total"),
            required::<bool>("runs_complete"),
            required::<BoundedVec<ToolAttemptView, TOOL_ATTEMPTS_SHOWN_MAX>>("tool_attempts"),
            required::<bool>("tool_attempts_complete"),
        ])
    }
}

impl WireSchema for UnknownEffect {
    fn schema() -> Value {
        object(vec![
            required::<UnknownKind>("kind"),
            required::<CommissionId>("commission"),
            required::<Id>("attempt"),
            required::<OperationId>("operation"),
        ])
    }
}

impl WireSchema for TaskView {
    fn schema() -> Value {
        object(vec![
            required::<TaskPart>("task"),
            required::<BoundedVec<TaskCommission, COMMISSIONS_SHOWN_MAX>>("commissions"),
            required::<bool>("complete"),
            required::<BoundedVec<UnknownEffect, UNKNOWN_MAX>>("unknown"),
            required::<u32>("unknown_more"),
        ])
    }
}

impl WireDocument for TaskView {
    const NAME: &'static str = "task_view";
    const TITLE: &'static str = "Work task view (WorkPort::task, command.work.show)";
}

impl WireSchema for WorkShowRequest {
    fn schema() -> Value {
        json!({
            "oneOf": [
                object(vec![required::<Id>("task")]),
                object(vec![required::<CommissionId>("commission")]),
            ]
        })
    }
}

impl WireDocument for WorkShowRequest {
    const NAME: &'static str = "show_request";
    const TITLE: &'static str = "Work show request (command.work.show)";
}

/// The export's self-contained schema documents: the view and the request.
pub fn documents() -> Vec<(String, Value)> {
    vec![
        crate::schema::document::<TaskView>(),
        crate::schema::document::<WorkShowRequest>(),
    ]
}
