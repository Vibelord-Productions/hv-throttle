//! OpenAI Chat Completions <-> Anthropic Messages payload translation.
//!
//! Lane A: OpenAI request -> Anthropic request (`translate_to_anthropic`) and
//! Anthropic non-stream response -> OpenAI response (`translate_from_anthropic`).
//! Lane B: Anthropic request -> OpenAI request (`translate_anthropic_req_to_openai`)
//! and OpenAI non-stream response -> Anthropic response
//! (`translate_openai_resp_to_anthropic`).
//!
//! All wire field names / block shapes here are dictated by the public OpenAI
//! and Anthropic API specifications and are reproduced verbatim.

use serde_json::{json, Value};

/// Default upper bound on generated tokens when the caller omits `max_tokens`.
const DEFAULT_MAX_TOKENS: u64 = 8096;

/// Anthropic `stop_reason` -> OpenAI `finish_reason` (unknown values pass through).
pub(crate) fn anthropic_stop_to_openai(reason: &str) -> &str {
    match reason {
        "end_turn" => "stop",
        "tool_use" => "tool_calls",
        "max_tokens" => "length",
        other => other,
    }
}

/// OpenAI `finish_reason` -> Anthropic `stop_reason` (inverse of the above).
pub(crate) fn openai_finish_to_anthropic(reason: &str) -> &str {
    match reason {
        "stop" => "end_turn",
        "tool_calls" => "tool_use",
        "length" => "max_tokens",
        other => other,
    }
}

/// Map an OpenAI model alias to a Claude model id. `claude-*` names pass through.
pub fn map_model(openai_model: &str) -> String {
    if openai_model.starts_with("claude-") {
        return openai_model.to_owned();
    }
    match openai_model {
        "gpt-4o" | "gpt-4.5" | "o1" | "o1-pro" | "o3" | "o3-pro" | "gpt-5" | "gpt-5.5" => {
            "claude-opus-4-8"
        }
        "gpt-4o-mini" | "gpt-4o-mini-2024-07-18" | "o1-mini" | "o3-mini" => {
            "claude-haiku-4-5-20251001"
        }
        _ => "claude-sonnet-4-6",
    }
    .to_owned()
}

/// Parse an OpenAI tool-call `arguments` string into a JSON value, falling back
/// to `{}` when it is absent or not valid JSON.
fn parse_tool_arguments(arguments: &Value) -> Value {
    serde_json::from_str::<Value>(arguments.as_str().unwrap_or("{}")).unwrap_or_else(|_| json!({}))
}

/// Render a tool-input value as the OpenAI `arguments` string: a JSON string is
/// forwarded verbatim, anything else is serialized.
fn tool_input_to_arguments(input: &Value) -> String {
    match input {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

// ---------------------------------------------------------------------------
// Lane A request: OpenAI ChatCompletions -> Anthropic Messages
// ---------------------------------------------------------------------------

/// One OpenAI `assistant` message carrying `tool_calls` -> Anthropic content blocks.
fn assistant_tool_calls_to_blocks(msg: &Value, tool_calls: &[Value]) -> Vec<Value> {
    let mut blocks = Vec::new();
    if let Some(text) = msg["content"].as_str().filter(|s| !s.is_empty()) {
        blocks.push(json!({"type": "text", "text": text}));
    }
    for tc in tool_calls {
        blocks.push(json!({
            "type": "tool_use",
            "id": tc["id"].as_str().unwrap_or(""),
            "name": tc["function"]["name"].as_str().unwrap_or(""),
            "input": parse_tool_arguments(&tc["function"]["arguments"]),
        }));
    }
    blocks
}

/// Translate an OpenAI Chat Completions request body into an Anthropic Messages body.
pub fn translate_to_anthropic(body: Value) -> Value {
    let claude_model = map_model(body["model"].as_str().unwrap_or("gpt-4o"));

    let mut system: Option<String> = None;
    let mut messages: Vec<Value> = Vec::new();

    if let Some(arr) = body["messages"].as_array() {
        for msg in arr {
            match msg["role"].as_str().unwrap_or("") {
                "system" => {
                    // A string system prompt is taken verbatim; any other shape
                    // (e.g. content-part array) is JSON-stringified into a plain
                    // string, since Anthropic `system` here is a bare string.
                    let content = msg["content"]
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| {
                            serde_json::to_string(&msg["content"]).unwrap_or_default()
                        });
                    system = Some(content);
                }
                "tool" => {
                    messages.push(json!({
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": msg["tool_call_id"].as_str().unwrap_or(""),
                            "content": msg["content"].as_str().unwrap_or(""),
                        }]
                    }));
                }
                role => {
                    if let Some(tool_calls) = msg["tool_calls"].as_array() {
                        let blocks = assistant_tool_calls_to_blocks(msg, tool_calls);
                        messages.push(json!({"role": "assistant", "content": blocks}));
                    } else {
                        // Non-string content (arrays, images) collapses to "".
                        let content = msg["content"].as_str().unwrap_or("");
                        messages.push(json!({"role": role, "content": content}));
                    }
                }
            }
        }
    }

    let mut req = json!({
        "model": claude_model,
        "messages": messages,
        "max_tokens": body["max_tokens"].as_u64().unwrap_or(DEFAULT_MAX_TOKENS),
        "stream": body["stream"].as_bool().unwrap_or(false),
    });

    if let Some(sys) = system {
        req["system"] = json!(sys);
    }
    if let Some(temp) = body.get("temperature") {
        req["temperature"] = temp.clone();
    }
    if let Some(stop) = body.get("stop") {
        req["stop_sequences"] = stop.clone();
    }

    if let Some(tools) = body["tools"].as_array() {
        let claude_tools: Vec<Value> = tools
            .iter()
            .filter_map(|t| {
                let func = &t["function"];
                Some(json!({
                    "name": func["name"].as_str()?,
                    "description": func["description"].as_str().unwrap_or(""),
                    "input_schema": func
                        .get("parameters")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                }))
            })
            .collect();
        if !claude_tools.is_empty() {
            req["tools"] = json!(claude_tools);
        }
    }

    req
}

// ---------------------------------------------------------------------------
// Lane A response: Anthropic Messages (non-stream) -> OpenAI ChatCompletions
// ---------------------------------------------------------------------------

/// Translate a complete (non-streaming) Anthropic response into OpenAI shape.
///
/// Tool-call `index` here is the **content-block index** (position in the
/// Anthropic `content` array) — deliberately different from the sequential
/// index used by the A->O streaming path. `thinking` blocks are dropped.
pub fn translate_from_anthropic(body: Value) -> Value {
    let model = body["model"]
        .as_str()
        .unwrap_or("claude-sonnet-4-6")
        .to_owned();

    let mut text_content = String::new();
    let mut tool_calls: Vec<Value> = Vec::new();
    if let Some(blocks) = body["content"].as_array() {
        for (idx, block) in blocks.iter().enumerate() {
            match block["type"].as_str() {
                Some("text") => text_content.push_str(block["text"].as_str().unwrap_or("")),
                Some("tool_use") => tool_calls.push(json!({
                    "id": block["id"].as_str().unwrap_or(""),
                    "type": "function",
                    "index": idx,
                    "function": {
                        "name": block["name"].as_str().unwrap_or(""),
                        "arguments": tool_input_to_arguments(&block["input"]),
                    }
                })),
                _ => {}
            }
        }
    }

    let finish_reason =
        anthropic_stop_to_openai(body["stop_reason"].as_str().unwrap_or("end_turn"));
    let input_tokens = body["usage"]["input_tokens"].as_u64().unwrap_or(0);
    let output_tokens = body["usage"]["output_tokens"].as_u64().unwrap_or(0);

    let mut message = json!({"role": "assistant", "content": text_content});
    if !tool_calls.is_empty() {
        message["tool_calls"] = json!(tool_calls);
    }

    json!({
        "id": super::ids::chatcmpl_id(),
        "object": "chat.completion",
        "model": model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": finish_reason,
        }],
        "usage": {
            "prompt_tokens": input_tokens,
            "completion_tokens": output_tokens,
            "total_tokens": input_tokens + output_tokens,
        }
    })
}

// ---------------------------------------------------------------------------
// Lane B request: Anthropic Messages -> OpenAI ChatCompletions
// ---------------------------------------------------------------------------

/// Stringify a tool_result `content` value: a string is taken as-is, otherwise
/// it is serialized to JSON.
fn tool_result_content_to_string(content: &Value) -> String {
    content
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| serde_json::to_string(content).unwrap_or_default())
}

/// Fold a regular Anthropic content-block array into one OpenAI message body:
/// text blocks concatenate into `content`, tool_use blocks become `tool_calls`,
/// everything else (images) is dropped.
fn content_blocks_to_openai_message(role: &str, blocks: &[Value]) -> Value {
    let mut text = String::new();
    let mut tool_calls: Vec<Value> = Vec::new();
    for b in blocks {
        match b["type"].as_str() {
            Some("text") => text.push_str(b["text"].as_str().unwrap_or("")),
            Some("tool_use") => tool_calls.push(json!({
                "id": b["id"].as_str().unwrap_or(""),
                "type": "function",
                "function": {
                    "name": b["name"].as_str().unwrap_or(""),
                    "arguments": tool_input_to_arguments(&b["input"]),
                },
            })),
            _ => {}
        }
    }
    let mut m = json!({"role": role, "content": text});
    if !tool_calls.is_empty() {
        m["tool_calls"] = json!(tool_calls);
    }
    m
}

/// Translate an Anthropic `/v1/messages` request into OpenAI `/v1/chat/completions`
/// shape. `target_model` is the already-resolved provider model (the Anthropic
/// body's own `model` is ignored).
pub fn translate_anthropic_req_to_openai(body: Value, target_model: &str) -> Value {
    let stream = body["stream"].as_bool().unwrap_or(false);
    let max_tokens = body["max_tokens"].as_u64().unwrap_or(DEFAULT_MAX_TOKENS);

    let mut messages: Vec<Value> = Vec::new();

    // A string system prompt is prepended; an array system prompt is dropped.
    if let Some(sys) = body["system"].as_str().filter(|s| !s.is_empty()) {
        messages.push(json!({"role": "system", "content": sys}));
    }

    if let Some(arr) = body["messages"].as_array() {
        for msg in arr {
            let role = msg["role"].as_str().unwrap_or("user");

            if let Some(blocks) = msg["content"].as_array() {
                // A message carrying any tool_result emits one `tool` message
                // per result, then skips the rest of that message (sibling text
                // / tool_use blocks are intentionally dropped).
                let has_tool_result = blocks.iter().any(|b| b["type"] == "tool_result");
                if has_tool_result {
                    for b in blocks {
                        if b["type"] == "tool_result" {
                            messages.push(json!({
                                "role": "tool",
                                "tool_call_id": b["tool_use_id"].as_str().unwrap_or(""),
                                "content": tool_result_content_to_string(&b["content"]),
                            }));
                        }
                    }
                    continue;
                }

                messages.push(content_blocks_to_openai_message(role, blocks));
            } else if let Some(s) = msg["content"].as_str() {
                messages.push(json!({"role": role, "content": s}));
            }
        }
    }

    let mut req = json!({
        "model": target_model,
        "messages": messages,
        "max_tokens": max_tokens,
        "stream": stream,
    });

    if stream {
        req["stream_options"] = json!({"include_usage": true});
    }
    if let Some(t) = body.get("temperature") {
        req["temperature"] = t.clone();
    }
    if let Some(sp) = body.get("stop_sequences") {
        req["stop"] = sp.clone();
    }

    if let Some(tools) = body["tools"].as_array() {
        let oai: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t["name"].as_str().unwrap_or(""),
                        "description": t["description"].as_str().unwrap_or(""),
                        "parameters": t
                            .get("input_schema")
                            .cloned()
                            .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                    }
                })
            })
            .collect();
        if !oai.is_empty() {
            req["tools"] = json!(oai);
        }
    }

    if let Some(tc) = body.get("tool_choice") {
        req["tool_choice"] = match tc["type"].as_str() {
            Some("any") => json!({"type": "required"}),
            Some("tool") => json!({"type": "function", "function": {"name": tc["name"]}}),
            _ => json!("auto"),
        };
    }

    req
}

// ---------------------------------------------------------------------------
// Lane B response: OpenAI ChatCompletions (non-stream) -> Anthropic Messages
// ---------------------------------------------------------------------------

/// Translate an OpenAI non-streaming response into Anthropic response shape.
pub fn translate_openai_resp_to_anthropic(body: Value, model: &str) -> Value {
    let choice = &body["choices"][0];
    let msg = &choice["message"];

    let mut content: Vec<Value> = Vec::new();
    if let Some(text) = msg["content"].as_str().filter(|s| !s.is_empty()) {
        content.push(json!({"type": "text", "text": text}));
    }
    if let Some(tcs) = msg["tool_calls"].as_array() {
        for tc in tcs {
            content.push(json!({
                "type": "tool_use",
                "id": tc["id"].as_str().unwrap_or(""),
                "name": tc["function"]["name"].as_str().unwrap_or(""),
                "input": parse_tool_arguments(&tc["function"]["arguments"]),
            }));
        }
    }

    let stop_reason =
        openai_finish_to_anthropic(choice["finish_reason"].as_str().unwrap_or("stop"));

    json!({
        "id": super::ids::msg_id(),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": null,
        "usage": {
            "input_tokens":  body["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
            "output_tokens": body["usage"]["completion_tokens"].as_u64().unwrap_or(0),
        }
    })
}
