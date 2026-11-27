//! The SSE tap: the Anthropic stream the serve loop returns, decoded into
//! `hv.inference/1` events (BEY-7522 wave 1 PR 3, plan decision 1).
//!
//! [`SseDecoder`] is a synchronous state machine over byte chunks. It emits
//! events in stream order: [`InferenceEvent::ServedModel`] at
//! `message_start`; [`InferenceEvent::TextDelta`] per text delta;
//! [`InferenceEvent::ReasoningDelta`] per thinking delta (the provider's
//! summarized thinking, form `summary`); [`InferenceEvent::ToolCall`] when a
//! tool-use block stops. A thinking or redacted-thinking block surfaces as
//! [`Step::Opaque`] **when it stops**, carrying the exact bytes custody will
//! hold and a later request will replay; the caller stores it and emits
//! `OpaqueReasoning { block_ref }` in the same position, so the reference
//! arrives in stream order. `message_stop` is [`Step::Stop`]; an `error`
//! event is [`Step::Failed`]. The caller builds `Completed` (with the
//! controls receipt and the attempt costs) after the stream ends, and
//! `Interrupted` when it ends without `message_stop`.
//!
//! A stored thinking block is `{"signature":...,"thinking":...,"type":"thinking"}`
//! as `serde_json` writes it (sorted keys), built from the accumulated
//! deltas; a redacted block is the provider's start object re-encoded the
//! same way. Those bytes are the block's one canonical form: what custody
//! stores is what the render replays.

use std::collections::BTreeMap;

#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicBool, Ordering};

use hv_contracts::ident::{BoundError, Content, Id, Label, Name, CONTENT_MAX_BYTES};
use hv_contracts::model::{ModelRef, ReasoningForm};
use hv_contracts::ports::inference::{
    CacheWriteBucket, InferenceEvent, ToolCallArguments, Usage, INFERENCE_EVENT_LINE_MAX_BYTES,
    TOOL_CALL_ARGUMENTS_MAX_BYTES,
};
use serde_json::{json, Value};

/// One decoded step. The caller takes one at a time and moves it on, so the
/// size of a completed event is not worth a box per step (the port's own
/// `InferenceEvent` makes the same call).
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// An event to forward as is.
    Event(InferenceEvent),
    /// A complete opaque reasoning block: the bytes to store.
    Opaque(Vec<u8>),
    /// The provider ended the message.
    Stop,
    /// The provider's `error` event.
    Failed {
        /// A snake_case reason.
        reason: Name,
        /// Whether the same call may be retried.
        retryable: bool,
    },
}

/// Aggregate limits applied while the native route decodes one provider
/// stream. The byte limit counts provider bytes accepted by the decoder; the
/// event limit counts decoded steps retained for emission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamLimits {
    /// The maximum aggregate provider bytes accepted for this stream.
    pub retained_bytes_max: usize,
    /// The maximum decoded steps accepted for this stream.
    pub events_max: usize,
    /// VIBE-3629 M2: for a reader that takes liveness lines, the longest the
    /// route stays silent while the provider's stream is open; `None` for a
    /// reader that did not ask, which gets none.
    pub liveness_every: Option<std::time::Duration>,
}

#[cfg(feature = "test-support")]
static AGGREGATE_CHECK_DISABLED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "test-support")]
pub(crate) fn aggregate_check_enabled() -> bool {
    !AGGREGATE_CHECK_DISABLED.load(Ordering::Acquire)
}

#[cfg(not(feature = "test-support"))]
#[inline]
fn aggregate_check_enabled() -> bool {
    true
}

#[cfg(feature = "test-support")]
pub(crate) fn disable_aggregate_check() {
    AGGREGATE_CHECK_DISABLED.store(true, Ordering::Release);
}

#[cfg(feature = "test-support")]
pub(crate) fn enable_aggregate_check() {
    AGGREGATE_CHECK_DISABLED.store(false, Ordering::Release);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetentionBound {
    Bytes,
    Events,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RetentionExceeded {
    pub bound: RetentionBound,
    pub observed: usize,
    pub limit: usize,
}

#[derive(Debug)]
pub(crate) struct LimitedDecode {
    pub steps: Vec<Step>,
    pub exceeded: Option<RetentionExceeded>,
}

#[derive(Clone, Debug)]
enum Block {
    Text,
    Thinking {
        text: String,
        signature: String,
    },
    Redacted(Value),
    ToolUse {
        id: String,
        name: String,
        input: String,
    },
    Other,
}

/// What a provider's stream held, counted by kind, for the native route's
/// terminal log line (VIBE-3682). No content: counts and bytes only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeenBlocks {
    /// Thinking blocks.
    pub thinking: u64,
    /// Redacted thinking blocks.
    pub redacted: u64,
    /// Text blocks.
    pub text: u64,
    /// Tool-use blocks.
    pub tool_use: u64,
    /// Blocks of any other kind.
    pub other: u64,
    /// Bytes of answer text, the opening text and every text delta.
    pub text_bytes: u64,
    /// Event payloads that were not JSON and so were skipped.
    pub skipped: u64,
}

/// What the provider said of a stop beyond its stop reason, read from
/// `message_delta.delta.stop_details` (VIBE-3682 part 1a; the provider's
/// refusal page and its SDK's RawMessageDeltaEvent Delta). Only the
/// category is kept, bounded; the explanation is outside text and is not
/// read here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StopDetails {
    /// No `stop_details` key was read.
    #[default]
    Absent,
    /// `stop_details` was null.
    Null,
    /// `stop_details` was an object: its category, or none when the
    /// category is null or not a string.
    Category(Option<String>),
}

/// The most characters of a stop category kept.
const STOP_CATEGORY_MAX_CHARS: usize = 64;

/// A refusal's explanation as the outcome may carry it (VIBE-3682 part 1b):
/// each control character but newline and tab replaced by U+FFFD, cut at a
/// character boundary to the contract's ShortText bound, and absent when
/// nothing is left. It is outside text: it reaches the outcome only, never
/// a log line, and the engine cleans it again where it is drawn.
fn bounded_explanation(raw: &str) -> Option<String> {
    let mut shown = String::new();
    for c in raw.chars() {
        let c = if c.is_control() && c != '\n' && c != '\t' {
            '\u{fffd}'
        } else {
            c
        };
        if shown.len() + c.len_utf8() > hv_contracts::ident::TEXT_MAX_BYTES {
            break;
        }
        shown.push(c);
    }
    (!shown.is_empty()).then_some(shown)
}

/// The decoder of one stream.
#[derive(Debug)]
pub struct SseDecoder {
    pending: Vec<u8>,
    data: String,
    blocks: BTreeMap<u64, Block>,
    requested: ModelRef,
    served_model: Option<String>,
    message_id: Option<String>,
    usage: Usage,
    cache_write_split: crate::pricing::CacheWriteSplit,
    stop_reason: Option<String>,
    stop_details: StopDetails,
    refusal_explanation: Option<String>,
    stopped: bool,
    failed: bool,
    retained_bytes: usize,
    events: usize,
    seen: SeenBlocks,
}

/// The longest one-line summary of a tool call.
const SUMMARY_MAX_CHARS: usize = 120;

impl SseDecoder {
    /// A decoder for a call that asked for `requested`.
    pub fn new(requested: &ModelRef) -> Self {
        Self {
            pending: Vec::new(),
            data: String::new(),
            blocks: BTreeMap::new(),
            requested: requested.clone(),
            served_model: None,
            message_id: None,
            usage: Usage::default(),
            cache_write_split: crate::pricing::CacheWriteSplit::Unreported,
            stop_reason: None,
            stop_details: StopDetails::Absent,
            refusal_explanation: None,
            stopped: false,
            failed: false,
            retained_bytes: 0,
            events: 0,
            seen: SeenBlocks::default(),
        }
    }

    /// Decode one chunk of the stream.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Step> {
        self.pending.extend_from_slice(chunk);
        let mut steps = Vec::new();
        while let Some(newline) = self.pending.iter().position(|byte| *byte == b'\n') {
            let raw: Vec<u8> = self.pending.drain(..=newline).collect();
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    let data = std::mem::take(&mut self.data);
                    self.dispatch(&data, &mut steps);
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("data:") {
                let rest = rest.strip_prefix(' ').unwrap_or(rest);
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(rest);
            }
            // `event:`, `id:`, `retry:` and comments carry nothing the data's
            // own `type` does not.
        }
        steps
    }

    /// Decode one chunk while enforcing the aggregate stream limits. A byte
    /// refusal happens before the chunk is copied into decoder state.
    pub(crate) fn push_limited(&mut self, chunk: &[u8], limits: StreamLimits) -> LimitedDecode {
        if !aggregate_check_enabled() {
            self.retained_bytes = self.retained_bytes.saturating_add(chunk.len());
            let steps = self.push(chunk);
            self.events = self.events.saturating_add(steps.len());
            return LimitedDecode {
                steps,
                exceeded: None,
            };
        }
        let Some(bytes) = self.retained_bytes.checked_add(chunk.len()) else {
            return LimitedDecode {
                steps: Vec::new(),
                exceeded: Some(RetentionExceeded {
                    bound: RetentionBound::Bytes,
                    observed: usize::MAX,
                    limit: limits.retained_bytes_max,
                }),
            };
        };
        if aggregate_check_enabled() && bytes > limits.retained_bytes_max {
            return LimitedDecode {
                steps: Vec::new(),
                exceeded: Some(RetentionExceeded {
                    bound: RetentionBound::Bytes,
                    observed: bytes,
                    limit: limits.retained_bytes_max,
                }),
            };
        }
        self.retained_bytes = bytes;
        let steps = self.push(chunk);
        let Some(events) = self.events.checked_add(steps.len()) else {
            return LimitedDecode {
                steps,
                exceeded: Some(RetentionExceeded {
                    bound: RetentionBound::Events,
                    observed: usize::MAX,
                    limit: limits.events_max,
                }),
            };
        };
        self.events = events;
        LimitedDecode {
            steps,
            exceeded: (aggregate_check_enabled() && events > limits.events_max).then_some(
                RetentionExceeded {
                    bound: RetentionBound::Events,
                    observed: events,
                    limit: limits.events_max,
                },
            ),
        }
    }

    /// Finish the decoder and enforce the event bound. Provider bytes were
    /// counted as chunks arrived, so the synthetic terminator adds no bytes.
    pub(crate) fn finish_limited(&mut self, limits: StreamLimits) -> LimitedDecode {
        let steps = self.finish();
        if !aggregate_check_enabled() {
            self.events = self.events.saturating_add(steps.len());
            return LimitedDecode {
                steps,
                exceeded: None,
            };
        }
        let Some(events) = self.events.checked_add(steps.len()) else {
            return LimitedDecode {
                steps,
                exceeded: Some(RetentionExceeded {
                    bound: RetentionBound::Events,
                    observed: usize::MAX,
                    limit: limits.events_max,
                }),
            };
        };
        self.events = events;
        LimitedDecode {
            steps,
            exceeded: (aggregate_check_enabled() && events > limits.events_max).then_some(
                RetentionExceeded {
                    bound: RetentionBound::Events,
                    observed: events,
                    limit: limits.events_max,
                },
            ),
        }
    }

    /// Decode what remains when the stream ends without a final blank line.
    pub fn finish(&mut self) -> Vec<Step> {
        let mut steps = Vec::new();
        if !self.pending.is_empty() {
            let mut tail = std::mem::take(&mut self.pending);
            tail.extend_from_slice(b"\n\n");
            steps = self.push(&tail);
        } else if !self.data.is_empty() {
            let data = std::mem::take(&mut self.data);
            self.dispatch(&data, &mut steps);
        }
        steps
    }

    /// Whether the provider ended the message.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// The model the provider reported serving.
    pub fn served_model(&self) -> Option<&str> {
        self.served_model.as_deref()
    }

    /// The provider's message id.
    pub fn message_id(&self) -> Option<&str> {
        self.message_id.as_deref()
    }

    /// Why the provider stopped.
    pub fn stop_reason(&self) -> Option<&str> {
        self.stop_reason.as_deref()
    }

    /// What the provider said of the stop beyond its reason (VIBE-3682).
    pub fn stop_details(&self) -> &StopDetails {
        &self.stop_details
    }

    /// A refusal's explanation, cleaned and bounded (VIBE-3682 part 1b): for
    /// the outcome only, never for a log line.
    pub fn refusal_explanation(&self) -> Option<&str> {
        self.refusal_explanation.as_deref()
    }

    /// What the stream held, by kind (VIBE-3682).
    pub fn seen(&self) -> SeenBlocks {
        self.seen
    }

    /// The tokens the provider reported, unknown where it reported none.
    pub fn usage(&self) -> Usage {
        self.usage.clone()
    }

    /// The call's cache write by the lifetime the provider billed it at, as
    /// the stream reported it (THR-FR-17): one bucket for the five-minute
    /// part and one for the one-hour part, each only when it holds tokens.
    /// When the stream stated a write and no split that reads (none, or one
    /// that is not two counts), the whole write is one bucket with no
    /// lifetime: unknown, never guessed. No write is no bucket.
    pub fn cache_write_buckets(&self) -> Vec<CacheWriteBucket> {
        use crate::pricing::CacheWriteSplit;
        let total = self.usage.cache_write_tokens.unwrap_or(0);
        match self.cache_write_split {
            CacheWriteSplit::Reported {
                five_minute,
                one_hour,
            } => [(300, five_minute), (3600, one_hour)]
                .into_iter()
                .filter(|(_, tokens)| *tokens > 0)
                .map(|(lifetime, tokens)| CacheWriteBucket {
                    lifetime_s: Some(lifetime),
                    tokens,
                })
                .collect(),
            CacheWriteSplit::Unreported | CacheWriteSplit::Invalid if total > 0 => {
                vec![CacheWriteBucket {
                    lifetime_s: None,
                    tokens: total,
                }]
            }
            CacheWriteSplit::Unreported | CacheWriteSplit::Invalid => Vec::new(),
        }
    }

    /// The served model as a port value: the reported model, else the one
    /// asked for when the report is not a valid name.
    pub fn served_model_ref(&self) -> ModelRef {
        let model = self
            .served_model
            .as_deref()
            .and_then(|model| Name::new(model).ok())
            .unwrap_or_else(|| self.requested.model.clone());
        ModelRef {
            pool: self.requested.pool.clone(),
            model,
            effort: self.requested.effort.clone(),
        }
    }

    fn absorb_usage(&mut self, usage: &Value) {
        let read = |key: &str| usage.get(key).and_then(Value::as_u64);
        if let Some(input) = read("input_tokens") {
            self.usage.input_tokens = Some(input);
        }
        if let Some(output) = read("output_tokens") {
            self.usage.output_tokens = Some(output);
        }
        if let Some(cache_read) = read("cache_read_input_tokens") {
            self.usage.cache_read_tokens = Some(cache_read);
        }
        if let Some(cache_write) = read("cache_creation_input_tokens") {
            self.usage.cache_write_tokens = Some(cache_write);
        }
        // The provider's own split of the write by billed lifetime
        // (`cache_creation`), when this usage object states one.
        if usage
            .get("cache_creation")
            .is_some_and(|split| !split.is_null())
        {
            self.cache_write_split = crate::quota::cache_write_split_from_usage(usage);
        }
    }

    fn dispatch(&mut self, data: &str, steps: &mut Vec<Step>) {
        if self.failed || data == "[DONE]" {
            return;
        }
        let Ok(value) = serde_json::from_str::<Value>(data) else {
            // Skipped, and counted for the route's terminal line (VIBE-3682),
            // so a dropped event is never invisible.
            self.seen.skipped = self.seen.skipped.saturating_add(1);
            return;
        };
        let index = value.get("index").and_then(Value::as_u64).unwrap_or(0);
        match value.get("type").and_then(Value::as_str).unwrap_or("") {
            "message_start" => {
                let message = &value["message"];
                self.served_model = message
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.message_id = message.get("id").and_then(Value::as_str).map(str::to_owned);
                if let Some(usage) = message.get("usage") {
                    self.absorb_usage(usage);
                }
                steps.push(Step::Event(InferenceEvent::ServedModel(
                    self.served_model_ref(),
                )));
            }
            "content_block_start" => {
                let block = &value["content_block"];
                let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
                let counter = match kind {
                    "thinking" => &mut self.seen.thinking,
                    "redacted_thinking" => &mut self.seen.redacted,
                    "text" => &mut self.seen.text,
                    "tool_use" => &mut self.seen.tool_use,
                    _ => &mut self.seen.other,
                };
                *counter = counter.saturating_add(1);
                let started = match kind {
                    "text" => {
                        let text = block.get("text").and_then(Value::as_str).unwrap_or("");
                        self.seen.text_bytes =
                            self.seen.text_bytes.saturating_add(text.len() as u64);
                        if !text.is_empty() {
                            steps.extend(delta_steps(text, None));
                        }
                        Block::Text
                    }
                    "thinking" => Block::Thinking {
                        text: block
                            .get("thinking")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        signature: block
                            .get("signature")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                    },
                    "redacted_thinking" => Block::Redacted(block.clone()),
                    "tool_use" => Block::ToolUse {
                        id: block
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        name: block
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        input: String::new(),
                    },
                    _ => Block::Other,
                };
                self.blocks.insert(index, started);
            }
            "content_block_delta" => {
                let delta = &value["delta"];
                let text = |key: &str| delta.get(key).and_then(Value::as_str).unwrap_or("");
                match (
                    delta.get("type").and_then(Value::as_str).unwrap_or(""),
                    self.blocks.get_mut(&index),
                ) {
                    ("text_delta", _) => {
                        let chunk = text("text");
                        self.seen.text_bytes =
                            self.seen.text_bytes.saturating_add(chunk.len() as u64);
                        steps.extend(delta_steps(chunk, None));
                    }
                    ("thinking_delta", Some(Block::Thinking { text: held, .. })) => {
                        let chunk = text("thinking");
                        held.push_str(chunk);
                        steps.extend(delta_steps(chunk, Some(ReasoningForm::Summary)));
                    }
                    ("signature_delta", Some(Block::Thinking { signature, .. })) => {
                        signature.push_str(text("signature"));
                    }
                    ("input_json_delta", Some(Block::ToolUse { input, .. })) => {
                        input.push_str(text("partial_json"));
                    }
                    _ => {}
                }
            }
            "content_block_stop" => match self.blocks.remove(&index) {
                Some(Block::Thinking { text, signature }) => {
                    let block =
                        json!({"type": "thinking", "thinking": text, "signature": signature});
                    steps.push(Step::Opaque(serde_json::to_vec(&block).unwrap_or_default()));
                }
                Some(Block::Redacted(block)) => {
                    steps.push(Step::Opaque(serde_json::to_vec(&block).unwrap_or_default()));
                }
                Some(Block::ToolUse { id, name, input }) => {
                    let arguments = if input.trim().is_empty() {
                        "{}".to_owned()
                    } else {
                        input
                    };
                    let summary = summarize(&name, &arguments);
                    let event = (|| {
                        Ok::<_, BoundError>(InferenceEvent::ToolCall {
                            call_id: Id::new(&id)?,
                            tool: Name::new(&name)?,
                            arguments: ToolCallArguments::new(arguments)?,
                            summary: Label::new(&summary)?,
                        })
                    })();
                    match event {
                        Ok(event) => steps.push(Step::Event(event)),
                        Err(error) => steps.push(Step::Failed {
                            reason: Name::new(match error {
                                BoundError::TooLong { max, .. }
                                    if max == TOOL_CALL_ARGUMENTS_MAX_BYTES =>
                                {
                                    "tool_call_too_large"
                                }
                                _ => "tool_call_invalid",
                            })
                            .expect("static refusal names fit Name"),
                            retryable: false,
                        }),
                    }
                }
                Some(Block::Text | Block::Other) | None => {}
            },
            "message_delta" => {
                if let Some(usage) = value.get("usage") {
                    self.absorb_usage(usage);
                }
                if let Some(reason) = value["delta"].get("stop_reason").and_then(Value::as_str) {
                    self.stop_reason = Some(reason.to_owned());
                }
                match value["delta"].get("stop_details") {
                    None => {}
                    Some(Value::Null) => {
                        self.stop_details = StopDetails::Null;
                        self.refusal_explanation = None;
                    }
                    Some(details) => {
                        self.refusal_explanation = details
                            .get("explanation")
                            .and_then(Value::as_str)
                            .and_then(bounded_explanation);
                        self.stop_details = StopDetails::Category(
                            details
                                .get("category")
                                .and_then(Value::as_str)
                                .map(|category| {
                                    category.chars().take(STOP_CATEGORY_MAX_CHARS).collect()
                                }),
                        );
                    }
                }
            }
            "message_stop" => {
                self.stopped = true;
                steps.push(Step::Stop);
            }
            "error" => {
                let kind = value["error"]
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("error");
                steps.push(Step::Failed {
                    reason: Name::new(&format!("upstream_{}", kind.trim_end_matches("_error")))
                        .ok()
                        .filter(|reason| {
                            reason
                                .as_str()
                                .bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                        })
                        .unwrap_or_else(|| {
                            Name::new("event_too_large").expect("static refusal name")
                        }),
                    retryable: matches!(
                        kind,
                        "overloaded_error" | "api_error" | "rate_limit_error"
                    ),
                });
            }
            _ => {}
        }
        self.failed = steps.iter().any(|step| matches!(step, Step::Failed { .. }));
    }
}

/// Split provider text before constructing bounded events. Invalid text ends
/// the stream; no content is truncated or substituted.
fn delta_steps(text: &str, form: Option<ReasoningForm>) -> Vec<Step> {
    // Providers may send an empty text delta between real chunks. TextDelta
    // carries at least one byte, so an empty provider delta has no port event.
    if text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut rest = text;
    loop {
        let mut end = rest.len().min(CONTENT_MAX_BYTES);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        match Content::new(&rest[..end]) {
            Ok(text) => out.push(Step::Event(match form {
                Some(form) => InferenceEvent::ReasoningDelta { form, text },
                None => InferenceEvent::TextDelta { text },
            })),
            Err(_) => {
                return vec![Step::Failed {
                    reason: Name::new("event_too_large").expect("static refusal name"),
                    retryable: false,
                }];
            }
        }
        rest = &rest[end..];
        if rest.is_empty() {
            return out;
        }
    }
}

/// The one-line form of a tool call for a person (the contract's
/// `ToolBody.summary`: "the command or an arguments digest"): the `command`
/// (or `cmd`) member's first line when the arguments carry one, otherwise
/// every top-level member in key order as `key: digest` (a string's first
/// line, numbers and bools verbatim, `[n items]`, `{n keys}`), bounded on
/// character boundaries. Never the tool name (the renderer prints it) and
/// never the raw JSON (VIBE-3045). The tool name is kept in the signature
/// for the call sites; the form does not use it.
fn summarize(_tool: &str, arguments: &str) -> String {
    const VALUE_MAX_CHARS: usize = 48;
    fn first_line(text: &str) -> String {
        let line = text.lines().next().unwrap_or("").trim();
        let mut out: String = line
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(VALUE_MAX_CHARS)
            .collect();
        if line.chars().count() > VALUE_MAX_CHARS {
            out.push('…');
        }
        out
    }
    fn digest(value: &serde_json::Value) -> String {
        match value {
            serde_json::Value::String(text) => first_line(text),
            serde_json::Value::Array(items) => format!("[{} items]", items.len()),
            serde_json::Value::Object(members) => format!("{{{} keys}}", members.len()),
            other => other.to_string(),
        }
    }
    let summary = match serde_json::from_str::<serde_json::Value>(arguments) {
        Ok(serde_json::Value::Object(members)) => {
            match members.get("command").or_else(|| members.get("cmd")) {
                Some(serde_json::Value::String(command)) => first_line(command),
                _ => members
                    .iter()
                    .map(|(key, value)| format!("{key}: {}", digest(value)))
                    .collect::<Vec<_>>()
                    .join(", "),
            }
        }
        Ok(other) => digest(&other),
        Err(_) => first_line(arguments),
    };
    if summary.chars().count() > SUMMARY_MAX_CHARS {
        let mut cut: String = summary.chars().take(SUMMARY_MAX_CHARS - 1).collect();
        cut.push('~');
        return cut;
    }
    summary
}

/// One event as one compact NDJSON line (the one-bus line codec's shape).
pub fn line(event: &InferenceEvent) -> Vec<u8> {
    let mut out = serde_json::to_vec(event).unwrap_or_default();
    out.push(b'\n');
    out
}

/// An event whose one line would pass the line bound and that is not a
/// delta the encoder may split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineTooLarge {
    /// The event's kind (`tool_call`, `completed`, ...).
    pub kind: &'static str,
    /// Its one line's length, in bytes, newline included.
    pub bytes: usize,
}

/// `event` as stream lines, each at most
/// [`INFERENCE_EVENT_LINE_MAX_BYTES`] with its newline: one line when it
/// fits; a `TextDelta` or `ReasoningDelta` that would not is split into
/// several events of the same kind on character boundaries, whose texts
/// concatenate to the original; any other event that would not fit is
/// [`LineTooLarge`] (the caller ends the stream with a typed `Failed`).
pub fn lines(event: &InferenceEvent) -> Result<Vec<Vec<u8>>, LineTooLarge> {
    lines_within(event, INFERENCE_EVENT_LINE_MAX_BYTES)
}

/// [`lines`] under the bound `max`.
pub(crate) fn lines_within(
    event: &InferenceEvent,
    max: usize,
) -> Result<Vec<Vec<u8>>, LineTooLarge> {
    let whole = line(event);
    if whole.len() <= max {
        return Ok(vec![whole]);
    }
    let refused = LineTooLarge {
        kind: kind_of(event),
        bytes: whole.len(),
    };
    let split = match event {
        InferenceEvent::TextDelta { text } => split_text(text.as_str(), max, &|piece: &str| {
            InferenceEvent::TextDelta {
                text: Content::new(piece).expect("a substring of valid Content"),
            }
        }),
        InferenceEvent::ReasoningDelta { form, text } => {
            let form = *form;
            split_text(text.as_str(), max, &|piece: &str| {
                InferenceEvent::ReasoningDelta {
                    form,
                    text: Content::new(piece).expect("a substring of valid Content"),
                }
            })
        }
        _ => None,
    };
    split.ok_or(refused)
}

/// The most bytes `serde_json` writes for one character inside a string
/// (`\u001f`).
const ESCAPED_CHAR_MAX: usize = 6;

/// Split `text` into the fewest events `make` builds whose lines each fit
/// `max`, cutting only on character boundaries. `None` when even one
/// character cannot fit beside the event's frame, or should a line come out
/// longer than measured (fail closed).
fn split_text(
    text: &str,
    max: usize,
    make: &dyn Fn(&str) -> InferenceEvent,
) -> Option<Vec<Vec<u8>>> {
    // Content is nonempty. Subtract one unescaped byte from a valid probe.
    let frame = line(&make("x")).len().checked_sub(1)?;
    let room = max.checked_sub(frame)?;
    if room < ESCAPED_CHAR_MAX {
        return None;
    }
    let mut out = Vec::new();
    let (mut start, mut used) = (0usize, 0usize);
    for (at, ch) in text.char_indices() {
        let cost = escaped_len(ch);
        if used + cost > room {
            out.push(line(&make(&text[start..at])));
            start = at;
            used = 0;
        }
        used += cost;
    }
    out.push(line(&make(&text[start..])));
    out.iter().all(|piece| piece.len() <= max).then_some(out)
}

/// The bytes `serde_json` writes for `ch` inside a string: two for a quote,
/// a backslash and the five short escapes, six for any other control
/// character, and its UTF-8 bytes for the rest.
fn escaped_len(ch: char) -> usize {
    match ch {
        '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
        c if u32::from(c) < 0x20 => ESCAPED_CHAR_MAX,
        c => c.len_utf8(),
    }
}

/// The wire name of `event`'s kind, for a log line.
fn kind_of(event: &InferenceEvent) -> &'static str {
    match event {
        InferenceEvent::Redelivered { .. } => "redelivered",
        InferenceEvent::TextDelta { .. } => "text_delta",
        InferenceEvent::ReasoningDelta { .. } => "reasoning_delta",
        InferenceEvent::OpaqueReasoning { .. } => "opaque_reasoning",
        InferenceEvent::ToolCallDelta { .. } => "tool_call_delta",
        InferenceEvent::ToolCall { .. } => "tool_call",
        InferenceEvent::ServedModel(_) => "served_model",
        InferenceEvent::Completed(_) => "completed",
        InferenceEvent::Failed { .. } => "failed",
        InferenceEvent::Interrupted => "interrupted",
        InferenceEvent::Attempt(_) => "attempt",
        InferenceEvent::ServedRoute(_) => "served_route",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requested() -> ModelRef {
        ModelRef {
            pool: Name::new("claude").unwrap(),
            model: Name::new("claude-sonnet-4-6").unwrap(),
            effort: None,
        }
    }

    /// A recorded-shape Claude exchange: thinking with a signature, text,
    /// a tool call, usage and stop.
    const EXCHANGE: &str = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":12,\"cache_read_input_tokens\":3,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Plan the \"}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"listing.\"}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"EqQBCkYI\"}}\n\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Listing.\"}}\n\n",
        "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "data: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"shell\",\"input\":{}}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\"}}\n\n",
        "data: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"ls\\\"}\"}}\n\n",
        "data: {\"type\":\"content_block_stop\",\"index\":2}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":42}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );

    fn decode_in(chunks: &[&[u8]]) -> (Vec<Step>, SseDecoder) {
        let mut decoder = SseDecoder::new(&requested());
        let mut steps = Vec::new();
        for chunk in chunks {
            steps.extend(decoder.push(chunk));
        }
        steps.extend(decoder.finish());
        (steps, decoder)
    }

    /// VIBE-3682: the decoder counts what the stream held by kind, and the
    /// answer text's bytes, for the route's terminal log line: here one
    /// thinking block, one text block of 8 bytes and one tool-use block.
    #[test]
    fn the_decoder_counts_each_block_kind_and_the_text_bytes() {
        let (_, decoder) = decode_in(&[EXCHANGE.as_bytes()]);
        assert_eq!(
            decoder.seen(),
            SeenBlocks {
                thinking: 1,
                text: 1,
                tool_use: 1,
                text_bytes: "Listing.".len() as u64,
                ..SeenBlocks::default()
            },
            "OBSERVED the counts {:?}; EXPECTED one thinking, one text of 8 bytes and one tool use",
            decoder.seen()
        );
    }

    /// VIBE-3682 (rocket-review's ask): an event payload that is not JSON is
    /// skipped, and counted, so a dropped event is never invisible. The
    /// stream's own end marker is not counted.
    #[test]
    fn a_payload_that_is_not_json_is_counted_as_skipped() {
        let (_, decoder) = decode_in(&[
            b"data: {not json\n\n",
            b"data: [DONE]\n\n",
            EXCHANGE.as_bytes(),
        ]);
        assert_eq!(
            decoder.seen().skipped,
            1,
            "OBSERVED {} skipped payloads; EXPECTED the one that is not JSON",
            decoder.seen().skipped
        );
    }

    #[test]
    fn native_inference_empty_text_delta_emits_no_event_and_one_byte_delta_emits_one_event() {
        assert!(delta_steps("", None).is_empty());
        let steps = delta_steps("x", None);
        assert_eq!(steps.len(), 1);
        assert!(matches!(
            &steps[0],
            Step::Event(InferenceEvent::TextDelta { text }) if text.as_str() == "x"
        ));
    }

    #[test]
    fn native_inference_sse_tap_emits_events_in_stream_order() {
        let (steps, decoder) = decode_in(&[EXCHANGE.as_bytes()]);
        let expected_block =
            br#"{"signature":"EqQBCkYI","thinking":"Plan the listing.","type":"thinking"}"#
                .to_vec();
        assert_eq!(
            steps,
            vec![
                Step::Event(InferenceEvent::ServedModel(requested())),
                Step::Event(InferenceEvent::ReasoningDelta {
                    form: ReasoningForm::Summary,
                    text: Content::new("Plan the ").unwrap(),
                }),
                Step::Event(InferenceEvent::ReasoningDelta {
                    form: ReasoningForm::Summary,
                    text: Content::new("listing.").unwrap(),
                }),
                Step::Opaque(expected_block),
                Step::Event(InferenceEvent::TextDelta {
                    text: Content::new("Listing.").unwrap()
                }),
                Step::Event(InferenceEvent::ToolCall {
                    call_id: Id::new("toolu_01").unwrap(),
                    tool: Name::new("shell").unwrap(),
                    arguments: ToolCallArguments::new(r#"{"cmd":"ls"}"#).unwrap(),
                    summary: Label::new("ls").unwrap(),
                }),
                Step::Stop,
            ]
        );
        assert!(decoder.stopped());
        assert_eq!(decoder.message_id(), Some("msg_01"));
        assert_eq!(decoder.stop_reason(), Some("tool_use"));
        let usage = decoder.usage();
        assert_eq!(usage.input_tokens, Some(12));
        assert_eq!(usage.output_tokens, Some(42));
        assert_eq!(usage.cache_read_tokens, Some(3));
        // Not reported: unknown, never zero.
        assert_eq!(usage.cache_write_tokens, None);
        assert_eq!(usage.reasoning_tokens, None);
    }

    /// THR-FR-17, m2: the provider's three prompt counts stay apart in the
    /// call's usage: the tokens written to the cache, the tokens read from
    /// it, and the plain input after the last mark. None is folded into
    /// another, and the per-lifetime object beside them changes none.
    // req: THR-FR-17
    #[test]
    fn the_providers_cache_write_cache_read_and_plain_input_counts_stay_apart() {
        let stream = concat!(
            "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_02\",\"model\":\"claude-sonnet-4-6\",",
            "\"usage\":{\"input_tokens\":120,\"cache_creation_input_tokens\":2000,\"cache_read_input_tokens\":30000,",
            "\"cache_creation\":{\"ephemeral_5m_input_tokens\":2000,\"ephemeral_1h_input_tokens\":0},\"output_tokens\":1}}}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":7}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );
        let (_, decoder) = decode_in(&[stream.as_bytes()]);
        let usage = decoder.usage();
        let observed = (
            usage.input_tokens,
            usage.cache_write_tokens,
            usage.cache_read_tokens,
            usage.output_tokens,
        );
        assert_eq!(
            observed,
            (Some(120), Some(2000), Some(30000), Some(7)),
            "OBSERVED (plain input, cache write, cache read, output) {observed:?}; EXPECTED the \
             provider's own four counts, each apart"
        );
    }

    /// THR-FR-17: the write's billed lifetime is the provider's own report.
    /// A five-minute write, a one-hour write and both together each give
    /// the buckets the stream stated; a write with no split, or with a split
    /// that is not two counts, is one bucket with no lifetime; no write is
    /// no bucket.
    // req: THR-FR-17
    #[test]
    fn the_cache_writes_lifetime_is_the_providers_own_split_or_unknown() {
        let buckets = |usage: &str| {
            let stream = format!(
                "data: {{\"type\":\"message_start\",\"message\":{{\"id\":\"msg_03\",\"model\":\"claude-sonnet-4-6\",\"usage\":{usage}}}}}\n\n\
                 data: {{\"type\":\"message_stop\"}}\n\n"
            );
            let (_, decoder) = decode_in(&[stream.as_bytes()]);
            decoder
                .cache_write_buckets()
                .into_iter()
                .map(|bucket| (bucket.lifetime_s, bucket.tokens))
                .collect::<Vec<_>>()
        };
        let split = |five: u64, hour: u64| {
            format!(
                "{{\"input_tokens\":120,\"cache_creation_input_tokens\":{},\"cache_read_input_tokens\":0,\
                 \"cache_creation\":{{\"ephemeral_5m_input_tokens\":{five},\"ephemeral_1h_input_tokens\":{hour}}},\"output_tokens\":1}}",
                five + hour
            )
        };
        assert_eq!(buckets(&split(2000, 0)), [(Some(300), 2000)]);
        assert_eq!(buckets(&split(0, 700)), [(Some(3600), 700)]);
        assert_eq!(
            buckets(&split(2000, 700)),
            [(Some(300), 2000), (Some(3600), 700)]
        );
        assert_eq!(
            buckets(r#"{"input_tokens":120,"cache_creation_input_tokens":2000,"output_tokens":1}"#),
            [(None, 2000)],
            "a write whose lifetime the stream did not state"
        );
        assert_eq!(
            buckets(
                r#"{"input_tokens":120,"cache_creation_input_tokens":2000,"cache_creation":{"ephemeral_5m_input_tokens":"many"},"output_tokens":1}"#
            ),
            [(None, 2000)],
            "a split that is not two counts"
        );
        assert!(
            buckets(r#"{"input_tokens":120,"output_tokens":1}"#).is_empty(),
            "no write"
        );
    }

    #[test]
    fn native_inference_sse_tap_is_independent_of_chunking() {
        let whole = decode_in(&[EXCHANGE.as_bytes()]).0;
        let bytes = EXCHANGE.as_bytes();
        let single: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(decode_in(&single).0, whole);
        let sevens: Vec<&[u8]> = bytes.chunks(7).collect();
        assert_eq!(decode_in(&sevens).0, whole);
        let crlf = EXCHANGE.replace('\n', "\r\n");
        assert_eq!(decode_in(&[crlf.as_bytes()]).0, whole);
    }

    #[test]
    fn native_inference_sse_tap_reports_errors_redacted_blocks_and_cuts() {
        let stream = concat!(
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\"}}\n\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"redacted_thinking\",\"data\":\"EmwKAhgB\"}}\n\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
        );
        let (steps, decoder) = decode_in(&[stream.as_bytes()]);
        assert_eq!(
            steps[1],
            Step::Opaque(br#"{"data":"EmwKAhgB","type":"redacted_thinking"}"#.to_vec())
        );
        assert_eq!(
            steps[2],
            Step::Failed {
                reason: Name::new("upstream_overloaded").unwrap(),
                retryable: true,
            }
        );
        // Ended without message_stop: the caller reports Interrupted.
        assert!(!decoder.stopped());
        // An unparseable served model falls back to the one asked for.
        let mut odd = SseDecoder::new(&requested());
        odd.push(
            b"data: {\"type\":\"message_start\",\"message\":{\"model\":\"bad \\\"name\"}}\n\n",
        );
        assert_eq!(odd.served_model_ref(), requested());
    }

    #[test]
    fn native_inference_events_are_one_compact_line_each() {
        let line = line(&InferenceEvent::TextDelta {
            text: Content::new("a\nb").unwrap(),
        });
        assert_eq!(line, b"{\"text_delta\":\"a\\nb\"}\n".to_vec());
        assert_eq!(line.iter().filter(|byte| **byte == b'\n').count(), 1);
    }

    /// Why `lines` for `event` under `max` is wrong, if it is: a line over
    /// the bound or without its one newline, a line that is not an event of
    /// the same kind, or delta texts that do not concatenate to the
    /// original (every other event must be its one unchanged line).
    fn split_violations(event: &InferenceEvent, lines: &[Vec<u8>], max: usize) -> Vec<String> {
        let mut problems = Vec::new();
        let mut text = String::new();
        for (index, piece) in lines.iter().enumerate() {
            if piece.len() > max {
                problems.push(format!("line {index}: {} bytes over {max}", piece.len()));
            }
            if piece.last() != Some(&b'\n') || piece.iter().filter(|b| **b == b'\n').count() != 1 {
                problems.push(format!("line {index}: not one newline-terminated line"));
            }
            match (serde_json::from_slice::<InferenceEvent>(piece), event) {
                (
                    Ok(InferenceEvent::TextDelta { text: chunk }),
                    InferenceEvent::TextDelta { .. },
                ) => {
                    text.push_str(chunk.as_str());
                }
                (
                    Ok(InferenceEvent::ReasoningDelta { form, text: chunk }),
                    InferenceEvent::ReasoningDelta { form: want, .. },
                ) if form == *want => text.push_str(chunk.as_str()),
                (Ok(decoded), _) if lines.len() == 1 && decoded == *event => {}
                (decoded, _) => problems.push(format!("line {index}: decoded as {decoded:?}")),
            }
        }
        match event {
            InferenceEvent::TextDelta { text: original }
            | InferenceEvent::ReasoningDelta { text: original, .. }
                if text != original.as_str() =>
            {
                problems.push("the pieces do not concatenate to the original text".to_owned());
            }
            _ => {}
        }
        problems
    }

    /// Text that exercises admitted escapes and every UTF-8 width.
    fn mixed(bytes: usize) -> String {
        let unit = "plain ascii é ü 😀 \"quoted\" back\\slash\nnew\tline 漢字 ";
        unit.repeat(bytes / unit.len() + 1)
    }

    #[test]
    fn native_inference_a_delta_past_the_line_bound_splits_on_char_boundaries() {
        let max = INFERENCE_EVENT_LINE_MAX_BYTES;
        let original = mixed(CONTENT_MAX_BYTES * 5 / 2);
        for form in [None, Some(ReasoningForm::Summary)] {
            let steps = delta_steps(&original, form);
            assert_eq!(steps.len(), 3);
            let mut joined = String::new();
            for step in steps {
                let Step::Event(event) = step else {
                    panic!("valid provider text")
                };
                let text = match &event {
                    InferenceEvent::TextDelta { text }
                    | InferenceEvent::ReasoningDelta { text, .. } => text,
                    _ => panic!("delta"),
                };
                assert!(text.as_str().len() <= CONTENT_MAX_BYTES);
                joined.push_str(text.as_str());
                assert!(line(&event).len() <= max);
                assert_eq!(lines(&event).unwrap(), vec![line(&event)]);
            }
            assert_eq!(joined, original);
        }
        // A small bound walks every boundary of the mixed text.
        for small in [ESCAPED_CHAR_MAX + 20, 41, 64, 97] {
            let event = InferenceEvent::TextDelta {
                text: Content::new(&mixed(300)).unwrap(),
            };
            let pieces = lines_within(&event, small).unwrap();
            assert_eq!(
                split_violations(&event, &pieces, small),
                Vec::<String>::new()
            );
        }
    }

    #[test]
    fn native_inference_line_bound_accepts_at_the_bound_and_refuses_a_tool_call_past_it() {
        let max = INFERENCE_EVENT_LINE_MAX_BYTES;
        // A maximum content chunk fits one line without further splitting.
        let exact = InferenceEvent::TextDelta {
            text: Content::new(&"a".repeat(CONTENT_MAX_BYTES)).unwrap(),
        };
        let pieces = lines(&exact).unwrap();
        assert_eq!(pieces, vec![line(&exact)]);
        assert!(pieces[0].len() <= max);
        // A tool call's arguments have their own encoded bound, leaving
        // reserve for the rest of the event, so the largest legal call still
        // fits the line cap and cannot be split.
        let call = InferenceEvent::ToolCall {
            call_id: Id::new("toolu_01").unwrap(),
            tool: Name::new("shell").unwrap(),
            arguments: ToolCallArguments::new("x".repeat(TOOL_CALL_ARGUMENTS_MAX_BYTES - 2))
                .unwrap(),
            summary: Label::new("shell").unwrap(),
        };
        assert_eq!(lines(&call).unwrap(), vec![line(&call)]);
        assert!(line(&call).len() <= max);
        assert_eq!(
            ToolCallArguments::new("x".repeat(TOOL_CALL_ARGUMENTS_MAX_BYTES - 1)),
            Err(BoundError::TooLong {
                max: TOOL_CALL_ARGUMENTS_MAX_BYTES,
                len: TOOL_CALL_ARGUMENTS_MAX_BYTES + 1,
            })
        );
    }

    #[test]
    fn native_inference_line_splitter_detector_goes_red_on_a_bad_split() {
        let event = InferenceEvent::TextDelta {
            text: Content::new(&mixed(300)).unwrap(),
        };
        // Sabotage 1: no split at all under a small bound.
        let unsplit = vec![line(&event)];
        assert!(!split_violations(&event, &unsplit, 64).is_empty());
        // The remaining sabotages are about content, under a bound every
        // line fits.
        let max = INFERENCE_EVENT_LINE_MAX_BYTES;
        // Sabotage 2: a split that loses a character.
        let InferenceEvent::TextDelta { text } = &event else {
            unreachable!()
        };
        let mut cut: Vec<Vec<u8>> = Vec::new();
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let mut end = rest.len().min(20);
            while !rest.is_char_boundary(end) {
                end -= 1;
            }
            cut.push(line(&InferenceEvent::TextDelta {
                text: Content::new(&rest[..end]).unwrap(),
            }));
            rest = &rest[end..];
        }
        let dropped: Vec<Vec<u8>> = cut
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != 3)
            .map(|(_, piece)| piece.clone())
            .collect();
        assert!(
            split_violations(&event, &cut, max).is_empty(),
            "the control split is clean"
        );
        assert!(!split_violations(&event, &dropped, max).is_empty());
        // Sabotage 3: a piece of another kind.
        let mut swapped = cut.clone();
        swapped[1] = line(&InferenceEvent::ReasoningDelta {
            form: ReasoningForm::Summary,
            text: Content::new("x").unwrap(),
        });
        assert!(!split_violations(&event, &swapped, max).is_empty());
        // Sabotage 4: two events joined on one line.
        let mut joined = cut;
        let second = joined.remove(1);
        joined[0].extend_from_slice(&second);
        assert!(!split_violations(&event, &joined, max).is_empty());
    }
    #[test]
    fn native_inference_over_bound_provider_reason_ends_with_event_too_large() {
        let data = format!(
            "data: {}\n\ndata: {}\n\n",
            json!({"type":"error", "error":{"type":"x".repeat(hv_contracts::ident::NAME_MAX_BYTES)}}),
            json!({"type":"message_stop"})
        );
        let (steps, decoder) = decode_in(&[data.as_bytes()]);
        assert_eq!(
            steps,
            vec![Step::Failed {
                reason: Name::new("event_too_large").unwrap(),
                retryable: false
            }]
        );
        assert!(!decoder.stopped());
    }

    #[test]
    fn native_inference_invalid_provider_content_ends_without_truncation() {
        for field in ["text", "thinking"] {
            let kind = if field == "text" { "text" } else { "thinking" };
            let data = format!(
                "data: {}\n\ndata: {}\n\ndata: {}\n\n",
                json!({"type":"content_block_start", "index":0, "content_block":{"type":kind}}),
                json!({"type":"content_block_delta", "index":0, "delta":{"type":format!("{kind}_delta"), field:"prefix\u{1}suffix"}}),
                json!({"type":"message_stop"})
            );
            let (steps, decoder) = decode_in(&[data.as_bytes()]);
            assert_eq!(
                steps,
                vec![Step::Failed {
                    reason: Name::new("event_too_large").unwrap(),
                    retryable: false
                }]
            );
            assert!(!decoder.stopped());
        }
    }
    #[test]
    fn native_inference_provider_one_over_content_bound_splits_without_loss() {
        let original = "x".repeat(CONTENT_MAX_BYTES + 1);
        for field in ["text", "thinking"] {
            let data = format!(
                "data: {}\n\ndata: {}\n\n",
                json!({"type":"content_block_start", "index":0, "content_block":{"type":field}}),
                json!({"type":"content_block_delta", "index":0, "delta":{"type":format!("{field}_delta"), field:original}})
            );
            let (steps, _) = decode_in(&[data.as_bytes()]);
            assert_eq!(steps.len(), 2);
            let mut joined = String::new();
            for (index, step) in steps.iter().enumerate() {
                let Step::Event(event) = step else {
                    panic!("a bounded delta")
                };
                let text = match event {
                    InferenceEvent::TextDelta { text } if field == "text" => text,
                    InferenceEvent::ReasoningDelta { text, .. } if field == "thinking" => text,
                    _ => panic!("the provider delta kind is preserved"),
                };
                assert_eq!(
                    text.as_str().len(),
                    if index == 0 { CONTENT_MAX_BYTES } else { 1 }
                );
                joined.push_str(text.as_str());
                assert!(line(event).len() <= INFERENCE_EVENT_LINE_MAX_BYTES);
            }
            assert_eq!(joined, original);
        }
    }

    /// VIBE-3045 (a): the summary is the contract's one-line form ("the
    /// command or an arguments digest"), for a person; never the tool name
    /// (the renderer prints it) and never the raw arguments JSON.
    // req: RKT-UX-1
    #[test]
    fn tool_call_summary_is_the_command_or_an_arguments_digest() {
        let patch = "--- note.txt\n+++ note.txt\n@@ -1 +1 @@\n-before\n+after\n";
        let summary = summarize(
            "apply_patch",
            &serde_json::json!({"patch": patch}).to_string(),
        );
        assert!(
            !summary.starts_with("apply_patch"),
            "OBSERVED summary {summary:?}; EXPECTED no tool name in it (the row prints the name)"
        );
        assert!(
            !summary.contains("{\"") && !summary.contains('\n'),
            "OBSERVED summary {summary:?}; EXPECTED a digest, not raw JSON, on one line"
        );
        assert_eq!(
            summary, "patch: --- note.txt",
            "OBSERVED summary {summary:?}; EXPECTED the one string member's first line as the digest"
        );
        assert_eq!(
            summarize("shell", r#"{"cmd":"ls -la src"}"#),
            "ls -la src",
            "EXPECTED the command itself"
        );
        assert_eq!(
            summarize(
                "search",
                r#"{"query":"fn main","limit":3,"paths":["src","tests"],"exact":true}"#
            ),
            "exact: true, limit: 3, paths: [2 items], query: fn main",
            "EXPECTED every member digested in key order"
        );
    }
}
