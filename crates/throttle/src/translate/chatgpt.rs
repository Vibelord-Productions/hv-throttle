//! Anthropic Messages <-> chatgpt.com `/backend-api/conversation` translation.
//!
//! The chatgpt.com backend is an observed private wire format, not a published
//! API: its `action:"next"` envelope, `author`/`content.parts` message shape,
//! and the hardcoded `end_turn` / zero-usage response are reproduced as facts.
//! chatgpt.com has no tool-use channel, so tools are stripped on the way in and
//! tool blocks are rendered into plain text.

use serde_json::{json, Value};

/// Map a Claude model id to a chatgpt.com model name. Only `haiku` gets the
/// mini variant; everything else (including `opus`) maps to `gpt-4o`.
pub fn map_model_to_chatgpt(model: &str) -> &str {
    if model.contains("haiku") {
        "gpt-4o-mini"
    } else {
        "gpt-4o"
    }
}

/// Flatten an Anthropic content value (a bare string, or a block array) into a
/// single text string. tool_use blocks render as `[Tool: name(args)]`;
/// tool_result blocks contribute their (stringified) content; other block types
/// are ignored.
pub fn extract_text_from_anthropic_content(content: &Value) -> String {
    if let Some(s) = content.as_str() {
        return s.to_owned();
    }
    let Some(arr) = content.as_array() else {
        return String::new();
    };

    let mut text = String::new();
    for block in arr {
        match block["type"].as_str() {
            Some("text") => text.push_str(block["text"].as_str().unwrap_or("")),
            Some("tool_use") => {
                let name = block["name"].as_str().unwrap_or("tool");
                let args = serde_json::to_string(&block["input"]).unwrap_or_default();
                text.push_str(&format!("[Tool: {name}({args})]"));
            }
            Some("tool_result") => {
                let result = block["content"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        serde_json::to_string(&block["content"]).unwrap_or_default()
                    });
                text.push_str(&result);
            }
            _ => {}
        }
    }
    text
}

/// Translate an Anthropic `/v1/messages` request into a chatgpt.com
/// `/backend-api/conversation` envelope. Tools are stripped; an array-shaped
/// `system` is dropped (only a string system prompt survives).
pub fn translate_anthropic_req_to_chatgpt(body: &Value) -> Value {
    let model = map_model_to_chatgpt(body["model"].as_str().unwrap_or("claude-sonnet-4-6"));
    let system_prompt = body["system"].as_str().unwrap_or("").to_owned();

    let mut messages: Vec<Value> = Vec::new();
    if let Some(arr) = body["messages"].as_array() {
        for msg in arr {
            let role = msg["role"].as_str().unwrap_or("user");
            let text = extract_text_from_anthropic_content(&msg["content"]);
            messages.push(json!({
                "id": super::ids::uuid_v4(),
                "author": {"role": role},
                "content": {"content_type": "text", "parts": [text]},
                "metadata": {}
            }));
        }
    }

    json!({
        "action": "next",
        "messages": messages,
        "model": model,
        "parent_message_id": super::ids::uuid_v4(),
        "system_prompt": system_prompt,
        "history_and_training_disabled": true,
        "supports_modapi": false,
    })
}

/// Translate a chatgpt.com non-streaming response into Anthropic response shape.
/// `stop_reason` is always `end_turn` and usage is always zero (chatgpt.com does
/// not surface either).
pub fn translate_chatgpt_resp_to_anthropic(body: Value, model: &str) -> Value {
    let text = body["message"]["content"]["parts"][0]
        .as_str()
        .unwrap_or("")
        .to_owned();
    json!({
        "id": super::ids::msg_id(),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "stop_sequence": null,
        "usage": {"input_tokens": 0, "output_tokens": 0}
    })
}
