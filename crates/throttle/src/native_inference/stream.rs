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

use hv_contracts::ident::Name;
use hv_contracts::model::{ModelRef, ReasoningForm};
use hv_contracts::ports::inference::{InferenceEvent, Usage};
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
        reason: String,
        /// Whether the same call may be retried.
        retryable: bool,
    },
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
    stop_reason: Option<String>,
    stopped: bool,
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
            stop_reason: None,
            stopped: false,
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

    /// The tokens the provider reported, unknown where it reported none.
    pub fn usage(&self) -> Usage {
        self.usage.clone()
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
    }

    fn dispatch(&mut self, data: &str, steps: &mut Vec<Step>) {
        if data == "[DONE]" {
            return;
        }
        let Ok(value) = serde_json::from_str::<Value>(data) else {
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
                let started = match block.get("type").and_then(Value::as_str).unwrap_or("") {
                    "text" => {
                        let text = block.get("text").and_then(Value::as_str).unwrap_or("");
                        if !text.is_empty() {
                            steps.push(Step::Event(InferenceEvent::TextDelta(text.to_owned())));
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
                        steps.push(Step::Event(InferenceEvent::TextDelta(
                            text("text").to_owned(),
                        )));
                    }
                    ("thinking_delta", Some(Block::Thinking { text: held, .. })) => {
                        let chunk = text("thinking");
                        held.push_str(chunk);
                        steps.push(Step::Event(InferenceEvent::ReasoningDelta {
                            form: ReasoningForm::Summary,
                            text: chunk.to_owned(),
                        }));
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
                    steps.push(Step::Event(InferenceEvent::ToolCall {
                        call_id: id,
                        tool: name,
                        arguments,
                        summary,
                    }));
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
                    reason: format!("upstream_{}", kind.trim_end_matches("_error")),
                    retryable: matches!(
                        kind,
                        "overloaded_error" | "api_error" | "rate_limit_error"
                    ),
                });
            }
            _ => {}
        }
    }
}

/// A one-line form of a tool call, bounded on character boundaries.
fn summarize(tool: &str, arguments: &str) -> String {
    let flat: String = arguments
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut summary = format!("{tool} {flat}");
    if summary.chars().count() > SUMMARY_MAX_CHARS {
        summary = summary.chars().take(SUMMARY_MAX_CHARS - 1).collect();
        summary.push('~');
    }
    summary
}

/// One event as one compact NDJSON line (the one-bus line codec's shape).
pub fn line(event: &InferenceEvent) -> Vec<u8> {
    let mut out = serde_json::to_vec(event).unwrap_or_default();
    out.push(b'\n');
    out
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
                    text: "Plan the ".to_owned(),
                }),
                Step::Event(InferenceEvent::ReasoningDelta {
                    form: ReasoningForm::Summary,
                    text: "listing.".to_owned(),
                }),
                Step::Opaque(expected_block),
                Step::Event(InferenceEvent::TextDelta("Listing.".to_owned())),
                Step::Event(InferenceEvent::ToolCall {
                    call_id: "toolu_01".to_owned(),
                    tool: "shell".to_owned(),
                    arguments: r#"{"cmd":"ls"}"#.to_owned(),
                    summary: r#"shell {"cmd":"ls"}"#.to_owned(),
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
                reason: "upstream_overloaded".to_owned(),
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
        let line = line(&InferenceEvent::TextDelta("a\nb".to_owned()));
        assert_eq!(line, b"{\"text_delta\":\"a\\nb\"}\n".to_vec());
        assert_eq!(line.iter().filter(|byte| **byte == b'\n').count(), 1);
    }
}
