//! The `rocket exec` headless contract (PRD RKT-RT-8, section 5B.17).
//!
//! `rocket exec` writes only versioned JSONL to stdout, one [`ExecLine`] per
//! line, and diagnostics to stderr. A stream starts with exactly one
//! `started` line and ends with exactly one `result` line, which carries the
//! five-axis outcome, a typed reason and the exit code. This module is the
//! contract: the line types, the exit-code table and the checks. It opens
//! no stream, reads no clock and spawns nothing. The `rocket` binary, which
//! is not in this cut, writes each line with [`super::codec::encode_document`]
//! under the same body bound as the protocol, so a line is never larger
//! than one frame.
//!
//! The exit codes are registered contract values (PRD section 10.1, class
//! 3): `exec.exit_codes` for 75, 77 and 130, and `exec.outcome_exits` for the
//! outcome failures. Four reasons have a code in neither source and take a
//! proposed one, owner rocket-cli: `unresolved_effects`,
//! `session_name_taken` and `inference_refused` exit 77 (a person must act),
//! and `output_schema_unmet` exits 1, as a failed required validation does.
//! A fifth is proposed by Rocket! (PRD RKT-OD-38): `tool_call_too_large`, a
//! model's tool call whose arguments pass
//! `ports::inference::TOOL_CALL_ARGUMENTS_MAX_BYTES`, so the stream ends
//! before the call runs; it fails the execution axis and exits 1, because
//! neither a wait nor a person changes what the model wrote.
//! One more has its code by ruling: `budget_refused`, a capacity refusal
//! whose cause is `budget` (`ports::inference::CapacityCause`), exits 77,
//! while the causes `pool` and `concurrency` stay `pool_refused` at 75
//! (coordinator ruling, 9 November 2026). Its word is ahead of the bw-tools
//! registry, as `inference_refused` and `tool_call_too_large` are.
//! `model_declined` is also an execution-axis refusal. It exits 77, like
//! `inference_refused`, and its word distinguishes the provider's refusal.
//!
//! Two of these words have a second producer, the engine (coordinator
//! ruling R148, 17 November 2026): `tool_call_too_large` and
//! `event_too_large`. The inference port gives each to what passes its own
//! bounds. The engine gives each to what the conversation cannot keep: a
//! tool call whose argument text is longer than one content value, and a
//! tool call or one model call's answer whose message the journal would
//! refuse under the conversation body bound. The word and exit 1 are the
//! same for both producers, and no line type, field or value is added for
//! the second one.

use serde::{Deserialize, Serialize};

use super::ids::{ItemId, ThreadId, TurnId};
use super::method::Event;
use super::outcome::{Delivery, Durability, Effects, Execution, TurnOutcome, Validation};
use super::request::ServerRequest;
use super::telemetry::UsageReport;
use crate::ident::{BoundedVec, Content, Generation, LIST_MAX, OperationId};
use crate::model::{ModelRef, WireEnum, wire_enum};

/// The JSONL stream version every line carries as `v`.
pub const EXEC_STREAM_VERSION: u32 = 1;

/// Exit code for a retryable condition: `exec.exit_codes.tempfail`
/// (sysexits `EX_TEMPFAIL`).
pub const EXIT_TEMPFAIL: i32 = 75;
/// Exit code for a refusal that needs a person:
/// `exec.exit_codes.no_permission` (sysexits `EX_NOPERM`).
pub const EXIT_NO_PERMISSION: i32 = 77;
/// Exit code after a cancel: `exec.exit_codes.cancelled`.
pub const EXIT_CANCELLED: i32 = 130;
/// Exit code of a failed required validation:
/// `exec.outcome_exits.validation_failed`.
pub const EXIT_VALIDATION_FAILED: i32 = 1;
/// Exit code of a durability or output failure:
/// `exec.outcome_exits.durability_failed` and `output_failed` (sysexits
/// `EX_IOERR`).
pub const EXIT_IO_ERROR: i32 = 74;
/// Exit code of a configuration refusal: `exec.outcome_exits.config_invalid`
/// and `registry_disabled` (sysexits `EX_CONFIG`).
pub const EXIT_CONFIG: i32 = 78;
/// Exit code of a run that was not started because this computer's Work
/// service could not be reached (`service_unreachable`; sysexits
/// `EX_UNAVAILABLE`). Ruled with the word (integration, 22 November 2026),
/// not registered in `exec.exit_codes`.
pub const EXIT_UNAVAILABLE: i32 = 69;

wire_enum! {
    /// Why a `rocket exec` run did not succeed: the words of the
    /// contract value `exec.exit_reasons`, the eight keys of
    /// `exec.outcome_exits`, and `cancelled` (`exec.exit_codes.cancelled`),
    /// spelled exactly as the registry has them. Inference refusals, including
    /// `inference_refused`, `budget_refused` and `tool_call_too_large`, are
    /// registered through the Hypervibe overlay; the drift tests read them from an
    /// amendments overlay.
    pub enum ExitReason {
        /// An effect's outcome is unknown after reconciliation (PRD section
        /// 5B.20).
        UnresolvedEffects = "unresolved_effects",
        /// The turn waited for the model service, which stayed unreachable,
        /// to the wait bound (VIBE-3832): the one meaning of this word.
        ThrottleUnreachable = "throttle_unreachable",
        /// The model call was refused, or could not be made, and was not
        /// tried again: every end at once that is not a wait run out
        /// (VIBE-3832, the coordinator's ruling of 27 November 2026). A
        /// refusal `start` returned, one the service answered, one the
        /// stream cannot place, and a catalogue read that could not be made.
        ThrottleCallFailed = "throttle_call_failed",
        /// The binding was refused.
        BindingRefused = "binding_refused",
        /// The pool refused past the wait bound: a capacity refusal whose
        /// cause is `pool` or `concurrency`.
        PoolRefused = "pool_refused",
        /// A budget refused the call: a capacity refusal whose cause is
        /// `budget`, of the team or of the person. A wait within the bound
        /// does not refill a budget, so a person must act (coordinator
        /// ruling, 9 November 2026).
        BudgetRefused = "budget_refused",
        /// Throttle refused the request as asked, with a typed inference
        /// refusal (`ports::inference::InferenceRefusal`) in the detail.
        InferenceRefused = "inference_refused",
        /// The model wrote a tool call whose arguments pass
        /// `ports::inference::TOOL_CALL_ARGUMENTS_MAX_BYTES` encoded, which
        /// the inference port does not carry: the stream ended before the
        /// call ran (PRD RKT-OD-38). The engine gives the same word to a
        /// call the conversation cannot keep: its argument text is longer
        /// than one content value (`ident::CONTENT_MAX_BYTES`), or the
        /// journal would refuse the record of the message that holds the
        /// call under the conversation body bound. The engine measures the
        /// call when it arrives, so such a call did not run either.
        ToolCallTooLarge = "tool_call_too_large",
        /// The request has too many messages.
        MessagesTooMany = "messages_too_many",
        /// The request has too many tools.
        ToolsTooMany = "tools_too_many",
        /// A tool descriptor exceeds its member bounds.
        ToolSpecTooLarge = "tool_spec_too_large",
        /// A provider event exceeds its member or line bounds. The engine
        /// gives the same word to one model call's answer that the
        /// conversation cannot keep: the journal would refuse the record of
        /// the message that holds it under the conversation body bound. The
        /// answer is left out of the conversation and the turn fails.
        EventTooLarge = "event_too_large",
        /// The model provider declined the call. The engine does not resend
        /// it, so a person must change the request.
        ModelDeclined = "model_declined",

        /// Throttle does not admit this client's class (T9, a typed 403).
        ClientNotAdmitted = "client_not_admitted",
        /// The plan's composition was refused (PRD RKT-UC-18).
        CompositionRefused = "composition_refused",
        /// The pinned route stayed unavailable past the wait bound.
        PinnedRouteUnavailable = "pinned_route_unavailable",
        /// The stream was cut mid-response.
        StreamInterrupted = "stream_interrupted",
        /// `--output-schema` can never be met; refused before inference.
        OutputSchemaUnsatisfiable = "output_schema_unsatisfiable",
        /// No answer met `--output-schema` within its retries.
        OutputSchemaUnmet = "output_schema_unmet",
        /// The custom name is taken.
        SessionNameTaken = "session_name_taken",
        /// Required validation failed, or a blocking stop hook reached its
        /// limit.
        ValidationFailed = "validation_failed",
        /// A journal append failed.
        DurabilityFailed = "durability_failed",
        /// Stdout broke.
        OutputFailed = "output_failed",
        /// The configuration is invalid.
        ConfigInvalid = "config_invalid",
        /// A live owner holds the run.
        RunActive = "run_active",
        /// A live owner holds the session.
        SessionLive = "session_live",
        /// A superseded writer acted after a takeover.
        WriterFenced = "writer_fenced",
        /// A registry-only resume argument while the registry is disabled.
        RegistryDisabled = "registry_disabled",
        /// The run was cancelled.
        Cancelled = "cancelled",
        /// The run was not started: this computer's Work service could not
        /// be reached on its socket (absent, nobody listening, or the
        /// connect did not complete within its bound), so nothing was sent
        /// and nothing was recorded (row (d), integration's admission of 22
        /// November 2026).
        ServiceUnreachable = "service_unreachable",
    }
}

/// An axis of the five-axis outcome (contract value `exec.outcome_axes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Axis {
    /// Whether the work ran to its end.
    Execution,
    /// Whether required validation passed.
    Validation,
    /// Whether the journal holds it.
    Durability,
    /// Whether the output reached its consumer.
    Delivery,
    /// Whether every effect is settled.
    Effects,
}

/// The axis `reason` makes unclean (PRD section 5B.17): a cut stream and a
/// cancel are execution, as is every refusal before inference; a failed
/// validation or an unmet output schema is validation; a failed append is
/// durability; a broken stdout is delivery; an unresolved effect is
/// effects.
pub fn axis_of(reason: ExitReason) -> Axis {
    use ExitReason as R;
    match reason {
        R::ValidationFailed | R::OutputSchemaUnmet => Axis::Validation,
        R::DurabilityFailed => Axis::Durability,
        R::OutputFailed => Axis::Delivery,
        R::UnresolvedEffects => Axis::Effects,
        R::ThrottleUnreachable
        | R::ThrottleCallFailed
        | R::BindingRefused
        | R::PoolRefused
        | R::BudgetRefused
        | R::InferenceRefused
        | R::ToolCallTooLarge
        | R::MessagesTooMany
        | R::ToolsTooMany
        | R::ToolSpecTooLarge
        | R::EventTooLarge
        | R::ModelDeclined
        | R::ClientNotAdmitted
        | R::CompositionRefused
        | R::PinnedRouteUnavailable
        | R::StreamInterrupted
        | R::OutputSchemaUnsatisfiable
        | R::SessionNameTaken
        | R::ConfigInvalid
        | R::RunActive
        | R::SessionLive
        | R::WriterFenced
        | R::RegistryDisabled
        | R::Cancelled
        | R::ServiceUnreachable => Axis::Execution,
    }
}

/// The exit code of a run with `outcome` and `reason`: 0 on success, else
/// the reason's code (the module documentation names the sources). A
/// failure with no reason exits [`EXIT_TEMPFAIL`]; [`ExecResult::checked`]
/// refuses that combination, so it never reaches stdout.
pub fn exit_code(outcome: &TurnOutcome, reason: Option<ExitReason>) -> i32 {
    use ExitReason as R;
    if outcome.is_success() {
        return 0;
    }
    match reason {
        None => EXIT_TEMPFAIL,
        Some(reason) => match reason {
            // PRD section 5B.17: wait within the bound, then exit 75.
            R::ThrottleUnreachable
            | R::ThrottleCallFailed
            | R::PoolRefused
            | R::PinnedRouteUnavailable
            | R::StreamInterrupted => EXIT_TEMPFAIL,
            // PRD section 5B.17: refusals that need a person.
            R::BindingRefused | R::ClientNotAdmitted | R::CompositionRefused => EXIT_NO_PERMISSION,
            // `exec.outcome_exits`; RKT-RT-8 puts an unsatisfiable schema
            // under `config_invalid`.
            R::OutputSchemaUnsatisfiable | R::ConfigInvalid | R::RegistryDisabled => EXIT_CONFIG,
            R::ValidationFailed => EXIT_VALIDATION_FAILED,
            R::DurabilityFailed | R::OutputFailed => EXIT_IO_ERROR,
            R::RunActive | R::SessionLive | R::WriterFenced => EXIT_TEMPFAIL,
            R::Cancelled => EXIT_CANCELLED,
            // Ruled with the word (row (d)): asking again once the service
            // runs can start the run; the step is a person's.
            R::ServiceUnreachable => EXIT_UNAVAILABLE,
            // Proposed codes, owner rocket-cli (module documentation).
            R::UnresolvedEffects | R::SessionNameTaken | R::InferenceRefused => EXIT_NO_PERMISSION,
            // Coordinator ruling, 9 November 2026: a spent budget needs a
            // person, so it exits at once instead of waiting out the bound.
            R::BudgetRefused => EXIT_NO_PERMISSION,
            // A provider decline needs a changed request, so it uses the
            // same person-action code as `inference_refused`.
            R::ModelDeclined => EXIT_NO_PERMISSION,
            R::OutputSchemaUnmet => EXIT_VALIDATION_FAILED,
            // Proposed code, owner Rocket! (PRD RKT-OD-38): the same call
            // would write the same arguments, and no person can widen the
            // line, so it exits 1 at once.
            R::ToolCallTooLarge => EXIT_VALIDATION_FAILED,
            R::MessagesTooMany | R::ToolsTooMany | R::ToolSpecTooLarge | R::EventTooLarge => {
                EXIT_VALIDATION_FAILED
            }
        },
    }
}

/// Whether `axis` is unclean in `outcome`.
fn axis_unclean(outcome: &TurnOutcome, axis: Axis) -> bool {
    match axis {
        Axis::Execution => outcome.execution != Execution::Completed,
        Axis::Validation => !matches!(
            outcome.validation,
            Validation::Passed | Validation::NotRequired
        ),
        Axis::Durability => outcome.durability != Durability::Durable,
        Axis::Delivery => outcome.delivery != Delivery::Complete,
        Axis::Effects => outcome.effects != Effects::Settled,
    }
}

/// Why an exec line, result or stream is refused. Decoding reports it as
/// `DecodeError::Invalid` at the value's pointer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExecInvariant {
    /// A line of another stream version.
    #[error("exec line version {0} is not the stream version")]
    Version(u32),
    /// A reason on a successful outcome, or none on a failed one.
    #[error("a result has a reason exactly when its outcome is not a success")]
    ReasonPresence,
    /// The reason's axis is clean in the outcome.
    #[error("reason `{0}` names an axis the outcome reports clean")]
    ReasonAxis(ExitReason),
    /// The outcome's own reason does not spell the result's reason.
    #[error("reason `{0}` is not the word the outcome's reason spells")]
    ReasonWord(ExitReason),
    /// The exit code disagrees with the outcome and the reason.
    #[error("exit code {found} disagrees with the outcome and reason, which give {expected}")]
    ExitCode {
        /// The code given.
        found: i32,
        /// The code [`exit_code`] gives.
        expected: i32,
    },
    /// Unknown effects with a settled effects axis.
    #[error("unresolved effects are listed, but the effects axis is settled")]
    UnresolvedButSettled,
    /// The first line is not `started`, or a second `started` line.
    #[error("a stream starts with exactly one started line")]
    Started,
    /// A line after the `result` line, or a stream with no `result` line.
    #[error("a stream ends with exactly one result line")]
    Finished,
    /// A sequence number out of order.
    #[error("line seq {found} where {expected} was expected")]
    Sequence {
        /// The number given.
        found: u64,
        /// The number expected.
        expected: u64,
    },
}

wire_enum! {
    /// How headless `rocket exec` handled a server request. Proposed words,
    /// owner rocket-cli. Headless mode never answers with a cancel: cancel
    /// is a local dismiss, never a decision option.
    pub enum HeadlessHandling {
        /// The effective permission policy decided it.
        Policy = "policy",
        /// It waits for an answer within `exec.wait_bound_s`.
        Wait = "wait",
        /// The bound passed with no answer: the turn was interrupted and
        /// the request withdrawn as `cancelled`.
        Interrupt = "interrupt",
    }
}

/// One stdout line of `rocket exec` (PRD RKT-RT-8). `seq` starts at 0 and
/// rises by one per line, so a consumer detects a lost line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ExecLineWire")]
pub struct ExecLine {
    /// The stream version: always [`EXEC_STREAM_VERSION`].
    pub v: u32,
    /// The line's sequence number.
    pub seq: u64,
    /// When it was written, milliseconds since the Unix epoch.
    pub at_unix_ms: u64,
    /// What it reports.
    pub payload: ExecPayload,
}

/// The wire form of an [`ExecLine`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecLineWire {
    v: u32,
    seq: u64,
    at_unix_ms: u64,
    payload: ExecPayload,
}

impl TryFrom<ExecLineWire> for ExecLine {
    type Error = ExecInvariant;

    fn try_from(wire: ExecLineWire) -> Result<ExecLine, ExecInvariant> {
        if wire.v != EXEC_STREAM_VERSION {
            return Err(ExecInvariant::Version(wire.v));
        }
        Ok(ExecLine {
            v: wire.v,
            seq: wire.seq,
            at_unix_ms: wire.at_unix_ms,
            payload: wire.payload,
        })
    }
}

/// What one exec line reports, adjacently tagged (`kind`, `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ExecPayload {
    /// The run started: always the first line.
    Started {
        /// The thread.
        thread: ThreadId,
        /// The first turn.
        turn: TurnId,
        /// The engine generation.
        generation: Generation,
        /// The model asked for.
        #[serde(deserialize_with = "crate::ident::nullable")]
        requested_model: Option<ModelRef>,
        /// The effective value of the setting `exec.wait_bound_s`, read at
        /// run time and echoed.
        wait_bound_s: u64,
        /// The run's commission in Work (S10 ruling A): the id
        /// `hyper economics cost <run>` takes, under which every model call
        /// of the run is recorded. Required and nullable, as every rocket.app
        /// member that may be empty: `null` means the session carries no
        /// commission (one composed before runs carried one).
        #[serde(deserialize_with = "crate::ident::nullable")]
        run: Option<crate::ports::work::CommissionId>,
    },
    /// A durable protocol event. Live deltas appear only when `--stream`
    /// asked for them, without a cursor, as on the socket.
    Event {
        /// The event.
        event: Box<Event>,
    },
    /// A server request and how headless mode handled it.
    Request {
        /// The request.
        request: ServerRequest,
        /// How it was handled.
        handling: HeadlessHandling,
    },
    /// The final assistant message, or the `--output-schema` answer once it
    /// is valid.
    Output {
        /// The text, or its first chunk.
        text: Content,
        /// Whether it is longer than this chunk.
        truncated: bool,
        /// The item that holds it.
        item: ItemId,
    },
    /// The one terminal result: always the last line.
    Result {
        /// The result.
        result: ExecResult,
    },
}

/// The one terminal result of a `rocket exec` run (PRD RKT-RT-8, section
/// 5B.17). It is consistent by construction: [`ExecResult::checked`] and
/// decoding refuse a reason on a success or none on a failure, a reason
/// whose axis is clean, a reason the outcome's own `reason` does not spell,
/// an exit code that [`exit_code`] does not give, and unresolved effects
/// under a settled effects axis (`outcome.success_requires_all_axes`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ExecResultWire")]
pub struct ExecResult {
    /// The five-axis outcome (contract value `exec.outcome_axes`).
    pub outcome: TurnOutcome,
    /// The process exit code: [`exit_code`] of the outcome and reason.
    pub exit_code: i32,
    /// Why it did not succeed; `None` exactly on success.
    pub reason: Option<ExitReason>,
    /// The thread.
    pub thread: ThreadId,
    /// How many turns ran.
    pub turns: u32,
    /// The item of the `output` line.
    pub final_item: Option<ItemId>,
    /// Whether the answer met `--output-schema`, when one was given.
    pub structured_output_valid: Option<bool>,
    /// The attempts used, bounded by the setting
    /// `exec.output_schema.max_retries` (read at run time), when
    /// `--output-schema` was given.
    pub output_schema_attempts: Option<u32>,
    /// The run's usage, with honest coverage: tokens only.
    pub usage: Option<UsageReport>,
    /// The operations whose outcome is unknown (PRD section 5B.20); any
    /// entry forces `effects: unresolved`.
    pub unresolved_effects: BoundedVec<OperationId, LIST_MAX>,
    /// The interrupted item, on `stream_interrupted`.
    pub partial_item: Option<ItemId>,
    /// The inference refusal row and the control or part it names.
    pub inference_refusal: Option<super::item::InferenceRefusalDetail>,
}

impl ExecResult {
    /// The result of a run over `turns` turns of `thread` with `outcome`
    /// and `reason`, with its exit code derived and every optional member
    /// empty. Refused when the reason and the outcome disagree.
    pub fn new(
        outcome: TurnOutcome,
        reason: Option<ExitReason>,
        thread: ThreadId,
        turns: u32,
    ) -> Result<ExecResult, ExecInvariant> {
        ExecResult {
            exit_code: exit_code(&outcome, reason),
            outcome,
            reason,
            thread,
            turns,
            final_item: None,
            structured_output_valid: None,
            output_schema_attempts: None,
            usage: None,
            unresolved_effects: BoundedVec::empty(),
            partial_item: None,
            inference_refusal: None,
        }
        .checked()
    }

    /// The result, if it is consistent.
    pub fn checked(self) -> Result<ExecResult, ExecInvariant> {
        let success = self.outcome.is_success();
        if success != self.reason.is_none() {
            return Err(ExecInvariant::ReasonPresence);
        }
        if let Some(reason) = self.reason
            && !axis_unclean(&self.outcome, axis_of(reason))
        {
            return Err(ExecInvariant::ReasonAxis(reason));
        }
        if let Some(reason) = self.reason
            && self.outcome.reason.as_ref().map(|word| word.as_str()) != Some(reason.wire())
        {
            return Err(ExecInvariant::ReasonWord(reason));
        }
        let expected = exit_code(&self.outcome, self.reason);
        if self.exit_code != expected {
            return Err(ExecInvariant::ExitCode {
                found: self.exit_code,
                expected,
            });
        }
        if !self.unresolved_effects.is_empty() && self.outcome.effects == Effects::Settled {
            return Err(ExecInvariant::UnresolvedButSettled);
        }
        Ok(self)
    }
}

/// The wire form of an [`ExecResult`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecResultWire {
    outcome: TurnOutcome,
    exit_code: i32,
    #[serde(deserialize_with = "crate::ident::nullable")]
    reason: Option<ExitReason>,
    thread: ThreadId,
    turns: u32,
    #[serde(deserialize_with = "crate::ident::nullable")]
    final_item: Option<ItemId>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    structured_output_valid: Option<bool>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    output_schema_attempts: Option<u32>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    usage: Option<UsageReport>,
    unresolved_effects: BoundedVec<OperationId, LIST_MAX>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    partial_item: Option<ItemId>,
    #[serde(deserialize_with = "crate::ident::nullable")]
    inference_refusal: Option<super::item::InferenceRefusalDetail>,
}

impl TryFrom<ExecResultWire> for ExecResult {
    type Error = ExecInvariant;

    fn try_from(wire: ExecResultWire) -> Result<ExecResult, ExecInvariant> {
        ExecResult {
            outcome: wire.outcome,
            exit_code: wire.exit_code,
            reason: wire.reason,
            thread: wire.thread,
            turns: wire.turns,
            final_item: wire.final_item,
            structured_output_valid: wire.structured_output_valid,
            output_schema_attempts: wire.output_schema_attempts,
            usage: wire.usage,
            unresolved_effects: wire.unresolved_effects,
            partial_item: wire.partial_item,
            inference_refusal: wire.inference_refusal,
        }
        .checked()
    }
}

/// Builds one exec stream line by line: the first line must be `started`,
/// nothing may follow the `result` line, and `seq` counts from 0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecStream {
    next_seq: u64,
    finished: bool,
}

impl ExecStream {
    /// A stream with no line yet.
    pub fn new() -> ExecStream {
        ExecStream::default()
    }

    /// The next line, reporting `payload` at `at_unix_ms`.
    pub fn line(
        &mut self,
        at_unix_ms: u64,
        payload: ExecPayload,
    ) -> Result<ExecLine, ExecInvariant> {
        if self.finished {
            return Err(ExecInvariant::Finished);
        }
        let started = matches!(payload, ExecPayload::Started { .. });
        if started != (self.next_seq == 0) {
            return Err(ExecInvariant::Started);
        }
        self.finished = matches!(payload, ExecPayload::Result { .. });
        let line = ExecLine {
            v: EXEC_STREAM_VERSION,
            seq: self.next_seq,
            at_unix_ms,
            payload,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        Ok(line)
    }

    /// Whether the `result` line has been written.
    pub fn is_finished(&self) -> bool {
        self.finished
    }
}

/// Check a whole stream as a consumer reads it: every line at the stream
/// version, `seq` from 0 without a gap, exactly one `started` line first
/// and exactly one `result` line last.
pub fn check_stream(lines: &[ExecLine]) -> Result<(), ExecInvariant> {
    let mut stream = ExecStream::new();
    for (expected, line) in (0u64..).zip(lines) {
        if line.v != EXEC_STREAM_VERSION {
            return Err(ExecInvariant::Version(line.v));
        }
        if line.seq != expected {
            return Err(ExecInvariant::Sequence {
                found: line.seq,
                expected,
            });
        }
        stream.line(line.at_unix_ms, line.payload.clone())?;
    }
    if stream.is_finished() {
        Ok(())
    } else {
        Err(ExecInvariant::Finished)
    }
}
