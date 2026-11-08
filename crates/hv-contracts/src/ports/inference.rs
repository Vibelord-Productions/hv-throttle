//! The inference port: one model call and its event stream (PRD RKT-TH-0,
//! RKT-TH-2; Rocket! plan section 4).
//!
//! Inference goes through Throttle only (operator ruling RKT-TH-0, settings
//! invariant `inference.throttle_only = true`). The port therefore names no
//! endpoint, key, account or URL: a request names a pool and a model
//! ([`ModelRef`]) and a request class, and only Throttle picks the account
//! and the route. The one implementation this port anticipates is the
//! Throttle adapter in `hv-inference`, which is not in this cut.
//!
//! A started call is an [`InferenceStream`] the engine pulls one event at a
//! time, so the engine stays sans-IO: it never waits on a socket.

use serde::{Deserialize, Serialize};

use crate::ident::OperationId;
use crate::model::{ModelRef, ReasoningForm, RequestClass};

/// One model call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceRequest {
    /// The call's operation id, stable across retries (harness model HC-3
    /// item 7).
    pub operation_id: OperationId,
    /// Why the call is made (contract value `request_class`, PRD RKT-CE-1).
    pub request_class: RequestClass,
    /// The pool, model and effort asked for. Throttle may serve another
    /// model; it reports the one it served.
    pub model: ModelRef,
    /// The conversation so far, oldest first.
    pub messages: Vec<PromptMessage>,
    /// The tools the model may call.
    pub tools: Vec<ToolSpec>,
}

/// One message of a model call's conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptMessage {
    /// Who wrote it.
    pub role: PromptRole,
    /// Its text.
    pub text: String,
}

/// Who wrote a [`PromptMessage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PromptRole {
    /// System instructions.
    System,
    /// The person driving the thread.
    User,
    /// The model.
    Assistant,
    /// The result of the tool call `call_id`.
    Tool {
        /// The model's call id the result answers.
        call_id: String,
    },
}

/// A tool the model may call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    /// The tool's name.
    pub name: String,
    /// What it does, for the model.
    pub description: String,
}

/// One event of a model call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InferenceEvent {
    /// A chunk of the answer's text.
    TextDelta(String),
    /// A chunk of readable or summary reasoning (PRD section 5B.19).
    ReasoningDelta {
        /// Readable or summary.
        form: ReasoningForm,
        /// The chunk.
        text: String,
    },
    /// An opaque reasoning block. Only its size and scope cross this port;
    /// the block stays with Throttle (PRD RKT-CM-6).
    OpaqueReasoning {
        /// The stored block's size, in bytes.
        bytes: u64,
        /// Throttle's reasoning scope token (T12), when it gives one.
        reasoning_scope: Option<String>,
    },
    /// The model calls a tool.
    ToolCall {
        /// The model's call id.
        call_id: String,
        /// The tool.
        tool: String,
        /// The arguments, as the model gave them.
        arguments: String,
        /// A one-line form of the call, for a person.
        summary: String,
    },
    /// The model Throttle serves this call with (PRD section 5B.19: the
    /// served model is reported, never copied from the requested one).
    ServedModel(ModelRef),
    /// The call finished.
    Completed(InferenceOutcome),
    /// The call failed.
    Failed {
        /// A snake_case reason (contract value `exec.exit_reasons` where one
        /// applies).
        reason: String,
        /// Whether the same call may be retried.
        retryable: bool,
    },
    /// The stream was cut before the call finished (PRD section 5B.17,
    /// "Stream cut mid-response").
    Interrupted,
}

/// How a call finished.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceOutcome {
    /// The model Throttle served.
    pub served_model: ModelRef,
    /// The tokens the call used, as far as they are known.
    pub usage: Usage,
    /// Throttle's request id, the join key for its accounting (PRD section
    /// 5B.6).
    pub request_id: Option<String>,
}

/// Token counts of one call. `None` means unknown, never zero (settings
/// invariant `usage.unknown_as_zero = false`).
///
/// ```
/// use hv_contracts::ports::inference::Usage;
///
/// let usage = Usage::default();
/// assert_eq!(usage.input_tokens, None);
/// assert_eq!(usage.reasoning_tokens, None);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// Input tokens.
    pub input_tokens: Option<u64>,
    /// Output tokens.
    pub output_tokens: Option<u64>,
    /// Tokens read from the prompt cache.
    pub cache_read_tokens: Option<u64>,
    /// Tokens written to the prompt cache.
    pub cache_write_tokens: Option<u64>,
    /// Reasoning tokens.
    pub reasoning_tokens: Option<u64>,
}

/// Why a call could not start (PRD section 5B.17). Each maps to a reason of
/// the contract value `exec.exit_reasons`: `throttle_unreachable`,
/// `pool_refused` and `client_not_admitted`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InferenceError {
    /// Throttle cannot be reached. There is no fallback route.
    #[error("throttle unreachable")]
    Unreachable,
    /// The pool refused the call.
    #[error("pool refused: {reason}")]
    Refused {
        /// Why, for a person.
        reason: String,
        /// When to retry, in milliseconds, when Throttle says.
        retry_after_ms: Option<u64>,
    },
    /// Throttle does not admit this client for the call's class (T9).
    #[error("client not admitted: {reason}")]
    NotAdmitted {
        /// Why, for a person.
        reason: String,
    },
}

/// A started model call. The engine pulls one event per step.
pub trait InferenceStream {
    /// The next event, or `None` when the stream ended. A stream that ends
    /// without [`InferenceEvent::Completed`] was cut (PRD section 5B.17).
    fn next_event(&mut self) -> Option<InferenceEvent>;

    /// Close the call upstream. The engine pulls no event after this.
    fn cancel(&mut self);
}

/// The inference port (PRD RKT-TH-0): start one model call through
/// Throttle.
pub trait InferencePort {
    /// Start `request`. A refusal to start is an [`InferenceError`]; a
    /// failure after the start arrives as an event.
    fn start(
        &mut self,
        request: InferenceRequest,
    ) -> Result<Box<dyn InferenceStream>, InferenceError>;
}
