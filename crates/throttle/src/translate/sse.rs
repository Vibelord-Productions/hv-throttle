//! Streaming SSE re-encoders.
//!
//! Four translators share one line-buffering discipline ([`DataLineBuffer`]):
//! bytes are decoded lossily, split on `\n`, `\r` trimmed, and only `data: `
//! payloads are acted on — with a partial trailing line carried across chunks.
//!
//! The two Anthropic->OpenAI translators (`translate_anthropic_stream` from a
//! `reqwest::Response` and `translate_body_anthropic_to_openai` from an axum
//! `Body`) are thin adapters over one shared core, so their output is guaranteed
//! byte-identical for identical input and id.

use axum::body::Body;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;

use super::openai_anthropic::{anthropic_stop_to_openai, openai_finish_to_anthropic};

/// SSE line buffer: accumulates lossily-decoded bytes and drains the payloads of
/// complete `data: ` lines, carrying an unterminated trailing line to the next
/// feed. Non-`data:` lines are discarded.
struct DataLineBuffer {
    buf: String,
}

impl DataLineBuffer {
    fn new() -> Self {
        Self { buf: String::new() }
    }

    /// Append a raw chunk and return every complete `data:` payload it completes.
    fn feed(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf.push_str(&String::from_utf8_lossy(chunk));
        let mut out = Vec::new();
        while let Some(nl) = self.buf.find('\n') {
            let line = self.buf[..nl].trim_end_matches('\r').to_owned();
            self.buf = self.buf[nl + 1..].to_owned();
            if let Some(data) = line.strip_prefix("data: ") {
                out.push(data.to_owned());
            }
        }
        out
    }
}

/// `data: {json}\n\n` framing for an OpenAI-style chunk.
fn data_frame(value: &Value) -> Bytes {
    Bytes::from(format!(
        "data: {}\n\n",
        serde_json::to_string(value).unwrap()
    ))
}

/// `event: <name>\ndata: {json}\n\n` framing for an Anthropic-style event.
fn event_frame(event: &str, value: &Value) -> Bytes {
    Bytes::from(format!(
        "event: {event}\ndata: {}\n\n",
        serde_json::to_string(value).unwrap()
    ))
}

// ===========================================================================
// Anthropic -> OpenAI stream (shared by #5 and #17)
// ===========================================================================

/// Per-tool-block bookkeeping keyed by the *source* block/call index:
/// `(target_index, id, name)`.
type ToolBlocks = HashMap<u64, (usize, String, String)>;

/// Translate one Anthropic SSE event into an OpenAI chunk, if it produces one.
/// Returns `None` for events that emit nothing (ignored types, empty text delta,
/// argument delta for an unknown block).
fn anthropic_event_to_openai_chunk(
    event: &Value,
    id: &str,
    tool_blocks: &mut ToolBlocks,
    tool_call_count: &mut usize,
) -> Option<Value> {
    match event["type"].as_str().unwrap_or("") {
        "content_block_start" => {
            let block_idx = event["index"].as_u64().unwrap_or(0);
            let cb = &event["content_block"];
            if cb["type"].as_str() != Some("tool_use") {
                return None;
            }
            let tool_id = cb["id"].as_str().unwrap_or("").to_owned();
            let tool_name = cb["name"].as_str().unwrap_or("").to_owned();
            // OpenAI tool index = order of tool blocks, independent of the
            // Anthropic content-block index.
            let oai_idx = *tool_call_count;
            *tool_call_count += 1;
            tool_blocks.insert(block_idx, (oai_idx, tool_id.clone(), tool_name.clone()));
            Some(json!({
                "id": id,
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {
                    "tool_calls": [{
                        "index": oai_idx,
                        "id": tool_id,
                        "type": "function",
                        "function": {"name": tool_name, "arguments": ""}
                    }]
                }, "finish_reason": null}]
            }))
        }
        "content_block_delta" => {
            let block_idx = event["index"].as_u64().unwrap_or(0);
            let delta = &event["delta"];
            match delta["type"].as_str() {
                Some("text_delta") => {
                    let text = delta["text"].as_str().unwrap_or("");
                    if text.is_empty() {
                        return None;
                    }
                    Some(json!({
                        "id": id,
                        "object": "chat.completion.chunk",
                        "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": null}]
                    }))
                }
                Some("input_json_delta") => {
                    let args = delta["partial_json"].as_str().unwrap_or("");
                    tool_blocks.get(&block_idx).map(|(oai_idx, _, _)| {
                        json!({
                            "id": id,
                            "object": "chat.completion.chunk",
                            "choices": [{"index": 0, "delta": {
                                "tool_calls": [{"index": oai_idx, "function": {"arguments": args}}]
                            }, "finish_reason": null}]
                        })
                    })
                }
                _ => None,
            }
        }
        "message_delta" => {
            let stop_reason = event["delta"]["stop_reason"].as_str().unwrap_or("stop");
            Some(json!({
                "id": id,
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": {},
                    "finish_reason": anthropic_stop_to_openai(stop_reason),
                }]
            }))
        }
        _ => None,
    }
}

/// Shared Anthropic->OpenAI re-encoder over any byte stream. Both public
/// entry points funnel through here so their output stays byte-identical.
fn anthropic_to_openai_core<St, E>(
    byte_stream: St,
    id: String,
) -> impl Stream<Item = Result<Bytes, io::Error>>
where
    St: Stream<Item = Result<Bytes, E>>,
    E: std::fmt::Display,
{
    async_stream::stream! {
        futures_util::pin_mut!(byte_stream);

        // Initial role chunk.
        yield Ok(data_frame(&json!({
            "id": id,
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": null}]
        })));

        let mut lines = DataLineBuffer::new();
        let mut tool_blocks: ToolBlocks = HashMap::new();
        let mut tool_call_count: usize = 0;

        while let Some(chunk) = byte_stream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    yield Err(io::Error::other(error.to_string()));
                    return;
                }
            };
            for data in lines.feed(&chunk) {
                if data == "[DONE]" {
                    continue;
                }
                let Ok(event) = serde_json::from_str::<Value>(&data) else { continue };
                if let Some(out) =
                    anthropic_event_to_openai_chunk(&event, &id, &mut tool_blocks, &mut tool_call_count)
                {
                    yield Ok(data_frame(&out));
                }
            }
        }

        yield Ok(Bytes::from("data: [DONE]\n\n"));
    }
}

/// Translate an Anthropic SSE `reqwest::Response` into OpenAI SSE chunks (#5).
pub fn translate_anthropic_stream(
    resp: reqwest::Response,
    chat_id: String,
) -> impl Stream<Item = Result<Bytes, io::Error>> {
    anthropic_to_openai_core(resp.bytes_stream(), chat_id)
}

/// Translate an Anthropic SSE axum `Body` into OpenAI SSE chunks (#17).
/// Byte-identical to [`translate_anthropic_stream`] for the same input + id.
pub fn translate_body_anthropic_to_openai(
    body: Body,
    chat_id: String,
) -> impl Stream<Item = Result<Bytes, io::Error>> {
    anthropic_to_openai_core(body.into_data_stream(), chat_id)
}

// ===========================================================================
// OpenAI -> Anthropic stream (#16)
// ===========================================================================

/// The `message_start` + `ping` preamble common to the Anthropic-output streams.
fn anthropic_stream_preamble(msg_id: &str, model: &str) -> Bytes {
    Bytes::from(format!(
        "event: message_start\ndata: {}\n\nevent: ping\ndata: {{\"type\":\"ping\"}}\n\n",
        serde_json::to_string(&json!({
            "type": "message_start",
            "message": {
                "id": msg_id, "type": "message", "role": "assistant",
                "content": [], "model": model, "stop_reason": null,
                "usage": {"input_tokens": 0, "output_tokens": 0}
            }
        }))
        .unwrap()
    ))
}

/// Translate an OpenAI SSE `Body` into Anthropic SSE events (#16).
///
/// Text lives at content-block index 0 (reserved even when no text arrives), so
/// the Nth tool call lands at index `N+1`. `usage` is scraped from any chunk's
/// top-level `usage` (from `stream_options.include_usage`); only `output_tokens`
/// is emitted. No trailing `[DONE]`.
pub fn translate_openai_stream_to_anthropic(
    body: Body,
    model: String,
    msg_id: String,
) -> impl Stream<Item = Result<Bytes, io::Error>> {
    async_stream::stream! {
        yield Ok(anthropic_stream_preamble(&msg_id, &model));

        let mut lines = DataLineBuffer::new();
        let mut content_block_open = false;
        // keyed by OpenAI tool-call index -> (my_idx, id, name)
        let mut tool_blocks: ToolBlocks = HashMap::new();
        let mut tool_call_count: usize = 0;
        let mut output_tokens: u64 = 0;
        let byte_stream = body.into_data_stream();
        futures_util::pin_mut!(byte_stream);

        while let Some(chunk) = byte_stream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    yield Err(io::Error::other(error.to_string()));
                    return;
                }
            };
            for data in lines.feed(&chunk) {
                if data == "[DONE]" {
                    continue;
                }
                let Ok(ev) = serde_json::from_str::<Value>(&data) else { continue };

                if let Some(u) = ev.get("usage") {
                    output_tokens = u["completion_tokens"].as_u64().unwrap_or(output_tokens);
                }

                let choice = &ev["choices"][0];
                let delta = &choice["delta"];

                // Text delta -> lazily open block 0, then a text_delta.
                if let Some(text) = delta["content"].as_str().filter(|s| !s.is_empty()) {
                    if !content_block_open {
                        content_block_open = true;
                        yield Ok(event_frame("content_block_start", &json!({
                            "type": "content_block_start", "index": 0,
                            "content_block": {"type": "text", "text": ""}
                        })));
                    }
                    yield Ok(event_frame("content_block_delta", &json!({
                        "type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": text}
                    })));
                }

                // Tool-call deltas.
                if let Some(tcs) = delta["tool_calls"].as_array() {
                    for tc in tcs {
                        let oai_idx = tc["index"].as_u64().unwrap_or(0);
                        if let Some(id) = tc["id"].as_str() {
                            let name = tc["function"]["name"].as_str().unwrap_or("").to_owned();
                            let my_idx = tool_call_count;
                            tool_call_count += 1;
                            tool_blocks.insert(oai_idx, (my_idx, id.to_owned(), name.clone()));
                            yield Ok(event_frame("content_block_start", &json!({
                                "type": "content_block_start",
                                "index": my_idx + 1, // +1: text block reserved at 0
                                "content_block": {"type": "tool_use", "id": id, "name": name, "input": {}}
                            })));
                        }
                        if let Some(args_chunk) = tc["function"]["arguments"].as_str() {
                            if let Some(&(my_idx, _, _)) = tool_blocks.get(&oai_idx) {
                                yield Ok(event_frame("content_block_delta", &json!({
                                    "type": "content_block_delta",
                                    "index": my_idx + 1,
                                    "delta": {"type": "input_json_delta", "partial_json": args_chunk}
                                })));
                            }
                        }
                    }
                }

                // Finish -> close open blocks, message_delta, message_stop.
                if let Some(fr) = choice["finish_reason"].as_str() {
                    let stop_reason = openai_finish_to_anthropic(fr);
                    if content_block_open {
                        yield Ok(event_frame("content_block_stop", &json!({
                            "type": "content_block_stop", "index": 0
                        })));
                    }
                    for (my_idx, _, _) in tool_blocks.values() {
                        yield Ok(event_frame("content_block_stop", &json!({
                            "type": "content_block_stop", "index": my_idx + 1
                        })));
                    }
                    yield Ok(event_frame("message_delta", &json!({
                        "type": "message_delta",
                        "delta": {"stop_reason": stop_reason, "stop_sequence": null},
                        "usage": {"output_tokens": output_tokens}
                    })));
                    yield Ok(Bytes::from(
                        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
                    ));
                }
            }
        }
    }
}

// ===========================================================================
// chatgpt.com -> Anthropic stream (#11)
// ===========================================================================

/// Translate a chatgpt.com SSE `Body` into Anthropic SSE events (#11).
///
/// chatgpt.com re-sends the FULL accumulated text (`message.content.parts[0]`)
/// every chunk, so deltas are recovered via a `prev_len` byte offset. The stream
/// terminates on `[DONE]` or `message.end_turn == true`. `stop_reason` is always
/// `end_turn` and usage always zero.
pub fn translate_chatgpt_stream_to_anthropic(
    body: Body,
    model: String,
    msg_id: String,
) -> impl Stream<Item = Result<Bytes, io::Error>> {
    async_stream::stream! {
        yield Ok(anthropic_stream_preamble(&msg_id, &model));

        let mut lines = DataLineBuffer::new();
        let mut content_block_open = false;
        let mut prev_len: usize = 0;
        let byte_stream = body.into_data_stream();
        futures_util::pin_mut!(byte_stream);

        'outer: while let Some(chunk) = byte_stream.next().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    yield Err(io::Error::other(error.to_string()));
                    return;
                }
            };
            for data in lines.feed(&chunk) {
                if data == "[DONE]" {
                    break 'outer;
                }
                let Ok(val) = serde_json::from_str::<Value>(&data) else { continue };

                let Some(text) = val["message"]["content"]["parts"][0].as_str() else {
                    continue;
                };
                let text = text.to_owned();

                // `.get()` guards against a shorter accumulated text than prev_len.
                let delta = text.get(prev_len..).unwrap_or("").to_owned();
                if !delta.is_empty() {
                    if !content_block_open {
                        content_block_open = true;
                        yield Ok(event_frame("content_block_start", &json!({
                            "type": "content_block_start", "index": 0,
                            "content_block": {"type": "text", "text": ""}
                        })));
                    }
                    yield Ok(event_frame("content_block_delta", &json!({
                        "type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": delta}
                    })));
                    prev_len = text.len();
                }

                if val["message"]["end_turn"].as_bool() == Some(true) {
                    break 'outer;
                }
            }
        }

        if content_block_open {
            yield Ok(event_frame("content_block_stop", &json!({
                "type": "content_block_stop", "index": 0
            })));
        }
        yield Ok(event_frame("message_delta", &json!({
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": null},
            "usage": {"output_tokens": 0}
        })));
        yield Ok(Bytes::from(
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing_body() -> Body {
        Body::from_stream(futures_util::stream::iter([Err::<Bytes, _>(
            io::Error::other("provider stream failed"),
        )]))
    }

    async fn collect_items<S>(stream: S) -> Vec<Result<Bytes, io::Error>>
    where
        S: Stream<Item = Result<Bytes, io::Error>>,
    {
        futures_util::pin_mut!(stream);
        let mut items = Vec::new();
        while let Some(item) = stream.next().await {
            items.push(item);
        }
        items
    }

    fn assert_error_without_synthetic_terminal(
        items: Vec<Result<Bytes, io::Error>>,
        forbidden_terminal: &str,
    ) {
        let mut forwarded = Vec::new();
        let mut errors = Vec::new();
        for item in items {
            match item {
                Ok(bytes) => forwarded.extend_from_slice(&bytes),
                Err(error) => errors.push(error.to_string()),
            }
        }
        assert_eq!(
            errors,
            ["provider stream failed"],
            "the translated stream must expose exactly the upstream body error"
        );
        let forwarded = String::from_utf8_lossy(&forwarded);
        assert!(
            !forwarded.contains(forbidden_terminal),
            "an upstream body error emitted a synthetic success terminal: {forwarded}"
        );
    }

    #[tokio::test]
    async fn translators_propagate_upstream_errors_without_synthetic_success() {
        // The axum-body entry point and reqwest entry point share
        // `anthropic_to_openai_core`, so this exercises both adapters' error arm.
        assert_error_without_synthetic_terminal(
            collect_items(translate_body_anthropic_to_openai(
                failing_body(),
                "chatcmpl-error".to_owned(),
            ))
            .await,
            "data: [DONE]",
        );

        assert_error_without_synthetic_terminal(
            collect_items(translate_openai_stream_to_anthropic(
                failing_body(),
                "claude-error".to_owned(),
                "msg-error".to_owned(),
            ))
            .await,
            "event: message_stop",
        );

        assert_error_without_synthetic_terminal(
            collect_items(translate_chatgpt_stream_to_anthropic(
                failing_body(),
                "claude-error".to_owned(),
                "msg-error".to_owned(),
            ))
            .await,
            "event: message_stop",
        );
    }
}
