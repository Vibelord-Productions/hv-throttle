//! Render one `InferenceRequest` into one Anthropic Messages body
//! (BEY-7522 wave 1 PR 3, plan decision 1).
//!
//! The body is written member by member. Every value Throttle builds is
//! encoded with `serde_json`; every replayed reasoning block is appended as
//! the exact bytes custody holds, so **forwarded bytes == stored bytes** by
//! construction (no re-encoding pass, no placeholder that a user string could
//! collide with). The serve loop forwards the body unchanged unless a strip
//! site withholds a control, and every such strip is on the receipt.
//!
//! A control the request leaves unset is absent from the body: Throttle
//! never fills one in. `max_output_tokens` included: the provider then
//! answers its own `max_tokens` error, which reaches the engine as `failed`.

use base64::Engine as _;
use hv_contracts::ports::inference::{
    InferenceRequest, InlineBlob, Part, PromptRole, RequestControls, ServiceTier, ToolChoice,
};
use serde_json::{json, Value};

use super::validate::Plan;

/// The rendered body and the `anthropic-beta` tokens it needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    /// The Messages body, `stream: true`.
    pub body: Vec<u8>,
    /// The betas the request asked for, in order.
    pub betas: Vec<String>,
}

/// Why a request cannot be written as an Anthropic body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderError(pub String);

fn encode(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// Write `{"k":v,...}` from already-encoded members.
fn object(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'{');
    for (index, (key, value)) in members.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(&encode(&Value::String((*key).to_owned())));
        out.push(b':');
        out.extend_from_slice(value);
    }
    out.push(b'}');
    out
}

/// Write `[a,b,...]` from already-encoded items.
fn array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(item);
    }
    out.push(b']');
    out
}

fn attachment(blob: &InlineBlob) -> Result<Value, RenderError> {
    let media_type = blob.media_type().as_str();
    let kind = if media_type.starts_with("image/") {
        "image"
    } else if media_type == "application/pdf" {
        "document"
    } else {
        return Err(RenderError(format!(
            "the Anthropic-native route carries image and PDF attachments, not `{media_type}`"
        )));
    };
    let data = base64::engine::general_purpose::STANDARD.encode(blob.data().as_slice());
    Ok(json!({
        "type": kind,
        "source": {"type": "base64", "media_type": media_type, "data": data},
    }))
}

fn tool_input(arguments: &str) -> Result<Value, RenderError> {
    let value: Value = serde_json::from_str(arguments)
        .map_err(|error| RenderError(format!("tool arguments are not JSON: {error}")))?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(RenderError(
            "tool arguments are not a JSON object".to_owned(),
        ))
    }
}

/// Render `request` as validated by `plan`.
pub fn render(request: &InferenceRequest, plan: &Plan) -> Result<Rendered, RenderError> {
    let mut system: Vec<Vec<u8>> = Vec::new();
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let mut part_index: u32 = 0;
    for message in &request.messages {
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for part in message.parts() {
            let index = part_index;
            part_index = part_index.saturating_add(1);
            match part {
                Part::Text { text } => {
                    blocks.push(encode(&json!({"type": "text", "text": text.as_str()})));
                }
                Part::Reasoning { .. } => {
                    // Only a block custody holds for this request is
                    // replayed, verbatim; a refused one is omitted.
                    if let Some(bytes) = plan.held.get(&index) {
                        blocks.push(bytes.clone());
                    }
                }
                Part::ToolUse {
                    call_id,
                    tool,
                    arguments,
                } => blocks.push(encode(&json!({
                    "type": "tool_use",
                    "id": call_id.as_str(),
                    "name": tool.as_str(),
                    "input": tool_input(arguments.as_str())?,
                }))),
                Part::ToolResult { call_id, content } => blocks.push(encode(&json!({
                    "type": "tool_result",
                    "tool_use_id": call_id.as_str(),
                    "content": content.as_str(),
                }))),
                Part::Attachment(blob) => blocks.push(encode(&attachment(blob)?)),
            }
        }
        match &message.role {
            PromptRole::System => system.extend(blocks),
            PromptRole::Tool { call_id } => {
                if blocks.is_empty() {
                    continue;
                }
                let result = object(&[
                    ("type", encode(&json!("tool_result"))),
                    ("tool_use_id", encode(&json!(call_id.as_str()))),
                    ("content", array(&blocks)),
                ]);
                messages.push(object(&[
                    ("role", encode(&json!("user"))),
                    ("content", array(&[result])),
                ]));
            }
            role => {
                // A message whose every part was omitted is dropped: the
                // provider refuses an empty content list.
                if blocks.is_empty() {
                    continue;
                }
                let role = if *role == PromptRole::Assistant {
                    "assistant"
                } else {
                    "user"
                };
                messages.push(object(&[
                    ("role", encode(&json!(role))),
                    ("content", array(&blocks)),
                ]));
            }
        }
    }

    let controls = &request.controls;
    let mut members: Vec<(&str, Vec<u8>)> =
        vec![("model", encode(&json!(request.model.model.as_str())))];
    if let Some(max) = controls.max_output_tokens {
        members.push(("max_tokens", encode(&json!(max))));
    }
    if !system.is_empty() {
        members.push(("system", array(&system)));
    }
    members.push(("messages", array(&messages)));
    if !request.tools.is_empty() {
        let tools: Vec<Vec<u8>> = request
            .tools
            .iter()
            .map(|tool| {
                encode(&json!({
                    "name": tool.name,
                    "description": tool.description,
                    // The port's tool spec names no schema; the route takes
                    // any object as input.
                    "input_schema": {"type": "object"},
                }))
            })
            .collect();
        members.push(("tools", array(&tools)));
    }
    if let Some(choice) = tool_choice(controls) {
        members.push(("tool_choice", encode(&choice)));
    }
    if let Some(budget) = controls.thinking_budget {
        members.push((
            "thinking",
            encode(&json!({"type": "enabled", "budget_tokens": budget})),
        ));
    }
    if let Some(effort) = plan.effort {
        let level = hv_contracts::model::WireEnum::wire(effort);
        members.push(("output_config", encode(&json!({"effort": level}))));
    }
    if let Some(milli) = controls.temperature_milli {
        members.push(("temperature", encode(&milli_number(milli))));
    }
    if let Some(milli) = controls.top_p_milli {
        members.push(("top_p", encode(&milli_number(milli))));
    }
    if let Some(top_k) = controls.top_k {
        members.push(("top_k", encode(&json!(top_k))));
    }
    if !controls.stop.is_empty() {
        let stop: Vec<&str> = controls.stop.iter().map(|stop| stop.as_str()).collect();
        members.push(("stop_sequences", encode(&json!(stop))));
    }
    match controls.service_tier {
        Some(ServiceTier::Auto) => members.push(("service_tier", encode(&json!("auto")))),
        Some(ServiceTier::Standard) => {
            members.push(("service_tier", encode(&json!("standard_only"))));
        }
        // The validator refuses every other tier before rendering.
        _ => {}
    }
    members.push(("stream", encode(&json!(true))));
    let betas = controls
        .betas
        .iter()
        .map(|beta| beta.as_str().to_owned())
        .collect();
    Ok(Rendered {
        body: object(&members),
        betas,
    })
}

/// Thousandths as a JSON number (`700` is `0.7`).
fn milli_number(milli: u32) -> Value {
    serde_json::Number::from_f64(f64::from(milli) / 1000.0)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

/// The Anthropic `tool_choice`, with `disable_parallel_tool_use` when the
/// request asked for sequential calls.
fn tool_choice(controls: &RequestControls) -> Option<Value> {
    let mut choice = match (&controls.tool_choice, controls.parallel_tool_calls) {
        (None, None) => return None,
        (None, Some(_)) | (Some(ToolChoice::Auto), _) => json!({"type": "auto"}),
        (Some(ToolChoice::None), _) => json!({"type": "none"}),
        (Some(ToolChoice::Required), _) => json!({"type": "any"}),
        (Some(ToolChoice::Named { tool }), _) => json!({"type": "tool", "name": tool.as_str()}),
    };
    if let (Some(parallel), Some(map)) = (controls.parallel_tool_calls, choice.as_object_mut()) {
        map.insert(
            "disable_parallel_tool_use".to_owned(),
            Value::Bool(!parallel),
        );
    }
    Some(choice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ident::{BoundedVec, Content, Id, Name, ShortText};
    use hv_contracts::ports::inference::{InlineBytes, PromptMessage, ToolSpec};

    fn request() -> InferenceRequest {
        serde_json::from_value(serde_json::json!({
            "operation_id": "018f6b1e-7c3a-7d4e-9f00-0123456789ab",
            "request_class": "main",
            "model": {"pool": "claude", "model": "claude-sonnet-4-6", "effort": null},
            "messages": [{"role": "system", "text": "be brief"}, {"role": "user", "text": "go"}],
            "tools": [],
            "controls": {"effort": null, "thinking_budget": null, "reasoning_summary": null,
                "verbosity": null, "temperature_milli": null, "top_p_milli": null, "top_k": null,
                "max_output_tokens": null, "stop": [], "tool_choice": null,
                "parallel_tool_calls": null, "response_format": null, "service_tier": null,
                "betas": [], "family_options": []},
            "catalog_revision": 0,
            "session": null
        }))
        .unwrap()
    }

    #[test]
    fn native_inference_render_leaves_every_unset_control_absent() {
        let rendered = render(&request(), &Plan::default()).unwrap();
        let body: Value = serde_json::from_slice(&rendered.body).unwrap();
        assert_eq!(body["model"], "claude-sonnet-4-6");
        assert_eq!(body["stream"], true);
        assert_eq!(body["system"][0]["text"], "be brief");
        assert_eq!(body["messages"][0]["role"], "user");
        assert_eq!(body["messages"][0]["content"][0]["text"], "go");
        for absent in [
            "max_tokens",
            "thinking",
            "output_config",
            "temperature",
            "top_p",
            "top_k",
            "stop_sequences",
            "tool_choice",
            "service_tier",
            "tools",
        ] {
            assert!(body.get(absent).is_none(), "{absent} was filled in");
        }
        assert!(rendered.betas.is_empty());
    }

    #[test]
    fn native_inference_render_maps_each_set_control() {
        let mut request = request();
        request.controls.max_output_tokens = Some(4096);
        request.controls.thinking_budget = Some(2048);
        request.controls.temperature_milli = Some(700);
        request.controls.top_k = Some(40);
        request.controls.stop = BoundedVec::new(vec![ShortText::new("END").unwrap()]).unwrap();
        request.controls.tool_choice = Some(ToolChoice::Required);
        request.controls.parallel_tool_calls = Some(false);
        request.controls.service_tier = Some(ServiceTier::Standard);
        request.controls.betas =
            BoundedVec::new(vec![Name::new("context-1m-2025-08-07").unwrap()]).unwrap();
        request.tools = vec![ToolSpec {
            name: "shell".to_owned(),
            description: "Run a command.".to_owned(),
        }];
        let plan = Plan {
            effort: Some(hv_contracts::ports::inference::Effort::Max),
            ..Plan::default()
        };
        let rendered = render(&request, &plan).unwrap();
        let body: Value = serde_json::from_slice(&rendered.body).unwrap();
        assert_eq!(body["max_tokens"], 4096);
        assert_eq!(
            body["thinking"],
            json!({"type": "enabled", "budget_tokens": 2048})
        );
        assert_eq!(body["output_config"]["effort"], "max");
        assert_eq!(body["temperature"], 0.7);
        assert_eq!(body["top_k"], 40);
        assert_eq!(body["stop_sequences"], json!(["END"]));
        assert_eq!(
            body["tool_choice"],
            json!({"type": "any", "disable_parallel_tool_use": true})
        );
        assert_eq!(body["service_tier"], "standard_only");
        assert_eq!(body["tools"][0]["input_schema"], json!({"type": "object"}));
        assert_eq!(rendered.betas, vec!["context-1m-2025-08-07".to_owned()]);
    }

    #[test]
    fn native_inference_render_replays_held_bytes_verbatim() {
        // Deliberately non-canonical spacing and key order: a re-encoding
        // pass would change these bytes.
        let stored =
            br#"{ "type":"thinking", "thinking":"plan \u00e9", "signature":"c2ln==" }"#.to_vec();
        let mut request = request();
        let assistant = PromptMessage::new(
            PromptRole::Assistant,
            BoundedVec::new(vec![
                Part::Reasoning {
                    form: hv_contracts::model::ReasoningForm::Opaque,
                    origin: hv_contracts::ports::inference::ReasoningOrigin {
                        served_model: request.model.clone(),
                        family: Name::new("claude").unwrap(),
                        engine: hv_contracts::model::Engine::Native,
                        response_id: None,
                    },
                    scope: None,
                    block_ref: Id::new("rb_held").unwrap(),
                    bytes: 64,
                },
                Part::ToolUse {
                    call_id: Id::new("toolu_1").unwrap(),
                    tool: Name::new("shell").unwrap(),
                    arguments: Content::new(r#"{"cmd":"ls"}"#).unwrap(),
                },
            ])
            .unwrap(),
        )
        .unwrap();
        request.messages.push(assistant);
        request.messages.push(
            PromptMessage::new(
                PromptRole::User,
                BoundedVec::new(vec![
                    Part::ToolResult {
                        call_id: Id::new("toolu_1").unwrap(),
                        content: Content::new("a b").unwrap(),
                    },
                    Part::Attachment(hv_contracts::ports::inference::InlineBlob::new(
                        Name::new("image/png").unwrap(),
                        InlineBytes::new(b"png".to_vec()).unwrap(),
                    )),
                ])
                .unwrap(),
            )
            .unwrap(),
        );
        // Parts: 0 system, 1 user text, 2 reasoning, 3 tool use, 4 result, 5 image.
        let mut plan = Plan::default();
        plan.held.insert(2, stored.clone());
        let rendered = render(&request, &plan).unwrap();
        assert!(
            rendered
                .body
                .windows(stored.len())
                .any(|window| window == stored.as_slice()),
            "the stored block is not in the body byte for byte"
        );
        let body: Value = serde_json::from_slice(&rendered.body).unwrap();
        let assistant = &body["messages"][1];
        assert_eq!(assistant["role"], "assistant");
        assert_eq!(assistant["content"][0]["signature"], "c2ln==");
        assert_eq!(assistant["content"][1]["input"], json!({"cmd": "ls"}));
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
        assert_eq!(body["messages"][2]["content"][1]["source"]["data"], "cG5n");
        // Without custody the block is omitted, never re-sent.
        let without = render(&request, &Plan::default()).unwrap();
        let body: Value = serde_json::from_slice(&without.body).unwrap();
        assert_eq!(body["messages"][1]["content"][0]["type"], "tool_use");
    }

    #[test]
    fn native_inference_render_refuses_what_the_route_cannot_carry() {
        let mut request = request();
        request.messages.push(
            PromptMessage::new(
                PromptRole::User,
                BoundedVec::new(vec![
                    Part::Text {
                        text: Content::new("see").unwrap(),
                    },
                    Part::Attachment(hv_contracts::ports::inference::InlineBlob::new(
                        Name::new("audio/wav").unwrap(),
                        InlineBytes::new(b"wav".to_vec()).unwrap(),
                    )),
                ])
                .unwrap(),
            )
            .unwrap(),
        );
        assert!(render(&request, &Plan::default()).is_err());
    }
}
