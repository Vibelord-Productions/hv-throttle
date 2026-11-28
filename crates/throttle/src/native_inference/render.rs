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
//! Only the controls the validator forwarded are written; a control the
//! request leaves unset, or one the catalogue could not cite (stripped as
//! `catalogue_unknown`), is absent from the body: Throttle never fills one
//! in. `max_output_tokens` included: the provider requires an output limit
//! of every request, so the validator refuses a request whose limit is not
//! forwarded (`output_limit_required`) and no such request is rendered. The
//! model is the catalogue entry's provider id when the catalogue serves the
//! model.
//!
//! Each tool carries its descriptor's JSON Schema (`ToolSpec.input_schema`):
//! every member and value kept; member order and number text normalized
//! deterministically. A tool whose descriptor has no schema takes any
//! object; schema text that is not a JSON object refuses the request before
//! dispatch.

use base64::Engine as _;
use hv_contracts::ports::inference::{
    Control, InferenceRequest, InlineBlob, OptionScalar, Part, PromptRole, RequestControls,
    ServiceTier, ToolChoice, ToolSpec,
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
    /// The body's `user` messages, as sent (after joining), for the route's
    /// terminal log line (VIBE-3682). A count, no content.
    pub user_messages: u64,
    /// The body's `assistant` messages, as sent.
    pub assistant_messages: u64,
    /// The same body with the provider's cache marks, when the plan decides
    /// marks and a block may carry one; `None` otherwise. `body` itself never
    /// carries a mark: the serve loop sends this twin only on an attempt to
    /// the call's first account whose bytes are still `body`'s own, so a
    /// replay to another account, or a body the loop rewrote, writes no
    /// cache the conversation's next call cannot read.
    pub marked_body: Option<Vec<u8>>,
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

/// A tool's `input_schema`: the JSON Schema text of its descriptor, parsed
/// and re-encoded with every member and value kept (nested schemas, `$ref`,
/// `required`, `additionalProperties`, enums); member order and number text
/// normalized deterministically. With serde_json's default features the
/// re-encode sorts members, normalizes number text and turns an integer
/// wider than 64 bits into a float; the deterministic bytes keep the prompt
/// cache stable. A schema text that does not
/// parse, or parses to anything but a JSON object, refuses the request
/// before dispatch: it is never replaced with a permissive schema.
///
/// The same rule, with mirrored tests, as hv-agent's Messages hedge
/// (`apps/hv-agent/src/inference/throttle/fallback.rs`, `tool_schema`); each
/// reader holds its own copy because hv-contracts builds no
/// `serde_json::Value` in production (decision D-T1).
fn tool_schema(tool: &ToolSpec) -> Result<Value, RenderError> {
    let Some(text) = tool.input_schema.as_ref().map(|schema| schema.as_str()) else {
        // The tool's descriptor names no schema; the route takes any object
        // as input.
        return Ok(json!({"type": "object"}));
    };
    match serde_json::from_str::<Value>(text) {
        Ok(schema @ Value::Object(_)) => Ok(schema),
        Ok(_) => Err(RenderError(format!(
            "tool `{}`: the input_schema text is not a JSON object",
            tool.name
        ))),
        Err(error) => Err(RenderError(format!(
            "tool `{}`: the input_schema text is not a JSON object: {error}",
            tool.name
        ))),
    }
}

/// Render `request` as validated by `plan`.
pub fn render(request: &InferenceRequest, plan: &Plan) -> Result<Rendered, RenderError> {
    let mut system: Vec<Vec<u8>> = Vec::new();
    // The conversation as the provider reads it: a role and its content
    // blocks. Adjacent messages of one role are one entry (`push_turn`).
    let mut turns: Vec<Turn> = Vec::new();
    let mut part_index: u32 = 0;
    for message in &request.messages {
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        // The indices in `blocks` of the message's own tool-result parts.
        let mut result_parts: Vec<usize> = Vec::new();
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
                    ..
                } => blocks.push(encode(&json!({
                    "type": "tool_use",
                    "id": call_id.as_str(),
                    "name": tool.as_str(),
                    "input": tool_input(arguments.as_str())?,
                }))),
                Part::ToolResult {
                    call_id, content, ..
                } => {
                    result_parts.push(blocks.len());
                    blocks.push(encode(&json!({
                        "type": "tool_result",
                        "tool_use_id": call_id.as_str(),
                        "content": content.as_str(),
                    })));
                }
                Part::Attachment(blob) => blocks.push(encode(&attachment(blob)?)),
            }
        }
        match &message.role {
            PromptRole::System => system.extend(blocks),
            PromptRole::Tool { call_id, .. } => {
                if blocks.is_empty() {
                    continue;
                }
                let result = object(&[
                    ("type", encode(&json!("tool_result"))),
                    ("tool_use_id", encode(&json!(call_id.as_str()))),
                    ("content", array(&blocks)),
                ]);
                push_turn(&mut turns, "user", vec![result], Vec::new());
            }
            role => {
                // A message whose every part was omitted is dropped: the
                // provider refuses an empty content list.
                if blocks.is_empty() {
                    continue;
                }
                if *role == PromptRole::Assistant {
                    push_turn(&mut turns, "assistant", Vec::new(), blocks);
                } else {
                    // A user message's own tool-result parts are results
                    // too: they stand with the other results, first.
                    let (mut results, mut rest) = (Vec::new(), Vec::new());
                    for (index, block) in blocks.into_iter().enumerate() {
                        if result_parts.contains(&index) {
                            results.push(block);
                        } else {
                            rest.push(block);
                        }
                    }
                    push_turn(&mut turns, "user", results, rest);
                }
            }
        }
    }

    // Each message's content as it stands on the wire: the results first.
    let contents: Vec<Vec<Vec<u8>>> = turns
        .iter()
        .map(|turn| turn.results.iter().chain(&turn.rest).cloned().collect())
        .collect();
    let messages: Vec<Vec<u8>> = turns
        .iter()
        .zip(&contents)
        .map(|(turn, content)| message(turn, content))
        .collect();

    let controls = &request.controls;
    let on = |control: Control| plan.forwarded.contains(&control);
    let model = plan
        .upstream_model
        .clone()
        .unwrap_or_else(|| request.model.model.as_str().to_owned());
    // A declared family option is a top-level member of its own name (the
    // catalogue declares `speed`, choice `fast`; the serve loop adds the
    // fast-mode beta itself). The validator checked each against its
    // declaration and refused a repeated one.
    let options: Vec<(String, Vec<u8>)> = if on(Control::FamilyOptions) {
        controls
            .family_options
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), encode(&option_value(value))))
            .collect()
    } else {
        Vec::new()
    };
    let mut members: Vec<(&str, Vec<u8>)> = vec![("model", encode(&json!(model)))];
    if let Some(max) = controls
        .max_output_tokens
        .filter(|_| on(Control::MaxOutputTokens))
    {
        members.push(("max_tokens", encode(&json!(max))));
    }
    if !system.is_empty() {
        members.push(("system", array(&system)));
    }
    members.push(("messages", array(&messages)));
    let tools: Vec<Vec<u8>> = request
        .tools
        .iter()
        .map(|tool| {
            Ok(encode(&json!({
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool_schema(tool)?,
            })))
        })
        .collect::<Result<_, RenderError>>()?;
    if !tools.is_empty() {
        members.push(("tools", array(&tools)));
    }
    if let Some(choice) = tool_choice(
        controls,
        on(Control::ToolChoice),
        on(Control::ParallelToolCalls),
    ) {
        members.push(("tool_choice", encode(&choice)));
    }
    if let Some(budget) = controls
        .thinking_budget
        .filter(|_| on(Control::ThinkingBudget))
    {
        members.push((
            "thinking",
            encode(&json!({"type": "enabled", "budget_tokens": budget})),
        ));
    }
    if let Some(effort) = plan.effort {
        let level = hv_contracts::model::WireEnum::wire(effort);
        members.push(("output_config", encode(&json!({"effort": level}))));
    }
    if let Some(milli) = controls
        .temperature_milli
        .filter(|_| on(Control::TemperatureMilli))
    {
        members.push(("temperature", encode(&milli_number(milli))));
    }
    if let Some(milli) = controls.top_p_milli.filter(|_| on(Control::TopPMilli)) {
        members.push(("top_p", encode(&milli_number(milli))));
    }
    if let Some(top_k) = controls.top_k.filter(|_| on(Control::TopK)) {
        members.push(("top_k", encode(&json!(top_k))));
    }
    if on(Control::Stop) {
        let stop: Vec<&str> = controls.stop.iter().map(|stop| stop.as_str()).collect();
        members.push(("stop_sequences", encode(&json!(stop))));
    }
    if on(Control::ServiceTier) {
        match controls.service_tier {
            Some(ServiceTier::Auto) => members.push(("service_tier", encode(&json!("auto")))),
            Some(ServiceTier::Standard) => {
                members.push(("service_tier", encode(&json!("standard_only"))));
            }
            // The validator refuses every other tier before rendering.
            _ => {}
        }
    }
    for (name, value) in &options {
        members.push((name.as_str(), value.clone()));
    }
    members.push(("stream", encode(&json!(true))));
    let betas = if on(Control::Betas) {
        controls
            .betas
            .iter()
            .map(|beta| beta.as_str().to_owned())
            .collect()
    } else {
        Vec::new()
    };
    let count = |role: &str| turns.iter().filter(|turn| turn.role == role).count() as u64;
    let unmarked = object(&members);
    // The cache marks, spent in the order of what the next call reads back:
    // the conversation's last block (it stands behind tools and system, so
    // one read covers all three), then the last system block, then the last
    // tool. Each keeps a read point of its own when a later part changes.
    let mut marks = 0_u32;
    let allowed = plan.cache_marks.unwrap_or(0);
    let mut marked_members = members;
    if marks < allowed {
        if let Some(conversation) = marked_conversation(&turns, &contents) {
            set_member(&mut marked_members, "messages", conversation);
            marks += 1;
        }
    }
    if marks < allowed {
        if let Some(blocks) = with_last_marked(&system) {
            set_member(&mut marked_members, "system", array(&blocks));
            marks += 1;
        }
    }
    if marks < allowed {
        if let Some(blocks) = with_last_marked(&tools) {
            set_member(&mut marked_members, "tools", array(&blocks));
            marks += 1;
        }
    }
    let marked_body = (marks > 0).then(|| object(&marked_members));
    Ok(Rendered {
        body: unmarked,
        betas,
        user_messages: count("user"),
        assistant_messages: count("assistant"),
        marked_body,
    })
}

/// One cache mark, as the last member of an object this module encoded: the
/// provider's default lifetime of five minutes (THR-FR-17; the one-hour
/// lifetime is a profile's control and is not written here).
const CACHE_MARK: &[u8] = br#","cache_control":{"type":"ephemeral"}"#;

/// `block` with a cache mark as its last member. `block` is a JSON object
/// with at least one member, as `encode` and `object` write it.
fn marked(block: &[u8]) -> Vec<u8> {
    let end = block.len().saturating_sub(1);
    let mut out = block[..end].to_vec();
    out.extend_from_slice(CACHE_MARK);
    out.push(b'}');
    out
}

/// Whether the provider takes a cache mark on `block`: a text block that is
/// not empty, a tool use, a tool result, an image, a document, or a tool
/// definition. Never a reasoning block: custody's bytes are forwarded
/// verbatim, and the provider caches a thinking block only beside other
/// content, never by a mark of its own.
fn markable(block: &[u8]) -> bool {
    if block.last() != Some(&b'}') {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<Value>(block) else {
        return false;
    };
    match value.get("type").and_then(Value::as_str) {
        Some("text") => value
            .get("text")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty()),
        Some("tool_use" | "tool_result" | "image" | "document") => true,
        // A tool definition carries no `type`: its name marks it.
        None => value.get("name").is_some() && value.get("input_schema").is_some(),
        Some(_) => false,
    }
}

/// `blocks` with its last block marked; `None` when there is none or the
/// last one may not carry a mark.
fn with_last_marked(blocks: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let (last, before) = blocks.split_last()?;
    if !markable(last) {
        return None;
    }
    let mut out = before.to_vec();
    out.push(marked(last));
    Some(out)
}

/// The `messages` array with the conversation's last block that may carry a
/// mark marked: the search walks back from the end, over a replayed
/// reasoning block or an empty text. `None` when no block may carry one.
fn marked_conversation(turns: &[Turn], contents: &[Vec<Vec<u8>>]) -> Option<Vec<u8>> {
    let (at_turn, at_block) = contents
        .iter()
        .enumerate()
        .rev()
        .find_map(|(turn, content)| {
            content
                .iter()
                .rposition(|block| markable(block))
                .map(|block| (turn, block))
        })?;
    let messages: Vec<Vec<u8>> = turns
        .iter()
        .zip(contents)
        .enumerate()
        .map(|(index, (turn, content))| {
            if index == at_turn {
                let mut content = content.clone();
                content[at_block] = marked(&content[at_block]);
                message(turn, &content)
            } else {
                message(turn, content)
            }
        })
        .collect();
    Some(array(&messages))
}

/// One message of the body: its role and its content.
fn message(turn: &Turn, content: &[Vec<u8>]) -> Vec<u8> {
    object(&[
        ("role", encode(&json!(turn.role))),
        ("content", array(content)),
    ])
}

/// Replace the value of the member `key`.
fn set_member(members: &mut [(&str, Vec<u8>)], key: &str, value: Vec<u8>) {
    if let Some(member) = members.iter_mut().find(|(name, _)| *name == key) {
        member.1 = value;
    }
}

/// One message of the conversation as the provider reads it: its role, the
/// tool results it holds and its other content blocks. On the wire the
/// results stand first, then the rest; each kind in the order it was sent.
struct Turn {
    role: &'static str,
    results: Vec<Vec<u8>>,
    rest: Vec<Vec<u8>>,
}

/// Add content to the conversation under `role`: to the last message when it
/// has the same role, as a new message otherwise (VIBE-3433).
///
/// Why one message: the engine sends one tool-role message for each tool
/// result, and the provider wants the results of an answer's tool calls in
/// the one user message that follows it (its reference also lists two
/// adjacent messages of one role among its refusals, and elsewhere says it
/// combines them: joined here, the body is right under both readings).
///
/// Why the results first: a person's text taken while tools ran can stand
/// between two results, or before them, in the engine's history, and the
/// provider's tool-use rule wants the results first and any text after.
/// No block is changed or dropped; a message boundary goes, and a result
/// moves before text of the same joined message.
fn push_turn(turns: &mut Vec<Turn>, role: &'static str, results: Vec<Vec<u8>>, rest: Vec<Vec<u8>>) {
    match turns.last_mut() {
        Some(last) if last.role == role => {
            last.results.extend(results);
            last.rest.extend(rest);
        }
        _ => turns.push(Turn {
            role,
            results,
            rest,
        }),
    }
}

/// One family option's value as JSON.
fn option_value(value: &OptionScalar) -> Value {
    match value {
        OptionScalar::Bool(flag) => json!(flag),
        OptionScalar::Integer(number) => json!(number),
        OptionScalar::Milli(milli) => milli_number(*milli),
        OptionScalar::Name(choice) => json!(choice.as_str()),
    }
}

/// Thousandths as a JSON number (`700` is `0.7`).
fn milli_number(milli: u32) -> Value {
    serde_json::Number::from_f64(f64::from(milli) / 1000.0)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

/// The Anthropic `tool_choice`, with `disable_parallel_tool_use` when the
/// request asked for sequential calls; each part only when forwarded.
fn tool_choice(controls: &RequestControls, choice_on: bool, parallel_on: bool) -> Option<Value> {
    let choice_set = controls.tool_choice.as_ref().filter(|_| choice_on);
    let parallel = controls.parallel_tool_calls.filter(|_| parallel_on);
    let mut choice = match (choice_set, parallel) {
        (None, None) => return None,
        (None, Some(_)) | (Some(ToolChoice::Auto), _) => json!({"type": "auto"}),
        (Some(ToolChoice::None), _) => json!({"type": "none"}),
        (Some(ToolChoice::Required), _) => json!({"type": "any"}),
        (Some(ToolChoice::Named { tool }), _) => json!({"type": "tool", "name": tool.as_str()}),
    };
    if let (Some(parallel), Some(map)) = (parallel, choice.as_object_mut()) {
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
    use hv_contracts::ports::inference::{InlineBytes, PromptMessage, Provenance};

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

    fn append_message(request: &mut InferenceRequest, message: PromptMessage) {
        let mut messages = std::mem::take(&mut request.messages).into_inner();
        messages.push(message);
        request.messages = messages.try_into().unwrap();
    }

    /// VIBE-3682: the rendered body counts its messages by role as sent,
    /// after joining: here the person's prompt, an assistant answer, and the
    /// person's next message are two user messages and one assistant.
    #[test]
    fn the_rendered_body_counts_its_messages_by_role() {
        let mut request = request();
        append_message(
            &mut request,
            PromptMessage::from_text(
                PromptRole::Assistant,
                Content::new("an answer").unwrap(),
                Provenance::Model,
            ),
        );
        append_message(
            &mut request,
            PromptMessage::from_text(
                PromptRole::User,
                Content::new("and now?").unwrap(),
                Provenance::Human,
            ),
        );
        let rendered = render(&request, &Plan::default()).unwrap();
        assert_eq!(
            (rendered.user_messages, rendered.assistant_messages),
            (2, 1),
            "OBSERVED (user, assistant) messages {:?}; EXPECTED (2, 1)",
            (rendered.user_messages, rendered.assistant_messages)
        );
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
        request.controls.family_options = BoundedVec::new(vec![(
            Name::new("speed").unwrap(),
            OptionScalar::Name(Name::new("fast").unwrap()),
        )])
        .unwrap();
        request.controls.betas =
            BoundedVec::new(vec![Name::new("context-1m-2025-08-07").unwrap()]).unwrap();
        request.tools = vec![ToolSpec {
            name: Name::new("shell").unwrap(),
            description: Content::new("Run a command.").unwrap(),
            input_schema: None,
        }]
        .try_into()
        .unwrap();
        let plan = Plan {
            effort: Some(hv_contracts::ports::inference::Effort::Max),
            forwarded: vec![
                Control::ThinkingBudget,
                Control::TemperatureMilli,
                Control::TopK,
                Control::MaxOutputTokens,
                Control::Stop,
                Control::ToolChoice,
                Control::ParallelToolCalls,
                Control::ServiceTier,
                Control::Betas,
                Control::FamilyOptions,
            ],
            upstream_model: Some("claude-sonnet-4-6-20260101".to_owned()),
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
        // A tool whose descriptor has no schema takes any object.
        assert_eq!(body["tools"][0]["input_schema"], json!({"type": "object"}));
        assert_eq!(rendered.betas, vec!["context-1m-2025-08-07".to_owned()]);
        assert_eq!(body["speed"], "fast");
        assert_eq!(body["model"], "claude-sonnet-4-6-20260101");
        // A control the validator did not forward is never written.
        let stripped = Plan {
            forwarded: vec![Control::MaxOutputTokens],
            ..Plan::default()
        };
        let rendered = render(&request, &stripped).unwrap();
        let body: Value = serde_json::from_slice(&rendered.body).unwrap();
        assert_eq!(body["max_tokens"], 4096);
        for absent in [
            "thinking",
            "temperature",
            "top_k",
            "stop_sequences",
            "tool_choice",
            "service_tier",
            "speed",
        ] {
            assert!(
                body.get(absent).is_none(),
                "{absent} was written though stripped"
            );
        }
        assert!(rendered.betas.is_empty());
        assert_eq!(body["model"], "claude-sonnet-4-6");
    }

    /// VIBE-3433: adjacent messages of one role are one message on the wire.
    /// The engine sends one tool-role message for each tool result, and the
    /// provider's reference refuses two adjacent messages of one role; so
    /// the results of an answer that called two tools, and a person's text
    /// after them, are the content of ONE `user` message, in their order.
    #[test]
    fn native_inference_render_joins_adjacent_messages_of_one_role() {
        let mut request = request();
        let call = |id: &str| Part::ToolUse {
            call_id: Id::new(id).unwrap(),
            tool: Name::new("shell").unwrap(),
            arguments: Content::new(r#"{"cmd":"ls"}"#).unwrap(),
            artefact: None,
        };
        append_message(
            &mut request,
            PromptMessage::new(
                PromptRole::Assistant,
                BoundedVec::new(vec![call("toolu_a"), call("toolu_b")]).unwrap(),
                Provenance::Model,
            )
            .unwrap(),
        );
        for (id, text) in [("toolu_a", "first"), ("toolu_b", "second")] {
            append_message(
                &mut request,
                PromptMessage::from_text(
                    PromptRole::Tool {
                        call_id: Id::new(id).unwrap(),
                        is_error: false,
                    },
                    Content::new(text).unwrap(),
                    Provenance::Tool,
                ),
            );
        }
        append_message(
            &mut request,
            PromptMessage::from_text(
                PromptRole::User,
                Content::new("and now?").unwrap(),
                Provenance::Human,
            ),
        );
        let rendered = render(&request, &Plan::default()).unwrap();
        let body: Value = serde_json::from_slice(&rendered.body).unwrap();
        let roles: Vec<&str> = body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| message["role"].as_str().unwrap())
            .collect();
        assert_eq!(
            roles,
            ["user", "assistant", "user"],
            "OBSERVED the roles {roles:?}; EXPECTED no two adjacent messages of one role"
        );
        let last = body["messages"][2]["content"].as_array().unwrap();
        let kinds: Vec<(&str, &str)> = last
            .iter()
            .map(|block| {
                (
                    block["type"].as_str().unwrap(),
                    block["tool_use_id"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                ("tool_result", "toolu_a"),
                ("tool_result", "toolu_b"),
                ("text", "")
            ],
            "OBSERVED the last user message's blocks {kinds:?}; EXPECTED both results in \
             their order, then the person's text"
        );
    }

    /// VIBE-3433: in a joined `user` message the tool results stand first,
    /// whatever the order the engine's history holds them in: a person's
    /// text taken while tools ran can stand between two results or before
    /// them, and the provider's tool-use rule wants every result of the
    /// answer's calls first and any text after. Each kind keeps its order.
    #[test]
    fn native_inference_render_puts_tool_results_before_text_in_a_joined_user_message() {
        let call = |id: &str| Part::ToolUse {
            call_id: Id::new(id).unwrap(),
            tool: Name::new("shell").unwrap(),
            arguments: Content::new(r#"{"cmd":"ls"}"#).unwrap(),
            artefact: None,
        };
        let result = |id: &str, text: &str| {
            PromptMessage::from_text(
                PromptRole::Tool {
                    call_id: Id::new(id).unwrap(),
                    is_error: false,
                },
                Content::new(text).unwrap(),
                Provenance::Tool,
            )
        };
        let steer = |text: &str| {
            PromptMessage::from_text(
                PromptRole::User,
                Content::new(text).unwrap(),
                Provenance::Human,
            )
        };
        // A steer between the two results, and a steer before both.
        for order in [[1usize, 0, 2], [0, 1, 2]] {
            let mut request = request();
            append_message(
                &mut request,
                PromptMessage::new(
                    PromptRole::Assistant,
                    BoundedVec::new(vec![call("toolu_a"), call("toolu_b")]).unwrap(),
                    Provenance::Model,
                )
                .unwrap(),
            );
            let pieces = [
                steer("keep it short"),
                result("toolu_a", "first"),
                result("toolu_b", "second"),
            ];
            for index in order {
                append_message(&mut request, pieces[index].clone());
            }
            let rendered = render(&request, &Plan::default()).unwrap();
            let body: Value = serde_json::from_slice(&rendered.body).unwrap();
            let last = body["messages"][2]["content"].as_array().unwrap();
            let kinds: Vec<(&str, &str)> = last
                .iter()
                .map(|block| {
                    (
                        block["type"].as_str().unwrap(),
                        block["tool_use_id"].as_str().unwrap_or(""),
                    )
                })
                .collect();
            assert_eq!(
                kinds,
                [
                    ("tool_result", "toolu_a"),
                    ("tool_result", "toolu_b"),
                    ("text", "")
                ],
                "OBSERVED the blocks {kinds:?} for the history order {order:?}; EXPECTED both \
                 results first, in their order, then the person's text"
            );
            assert_eq!(body["messages"].as_array().unwrap().len(), 3);
        }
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
                    artefact: None,
                },
                Part::ToolUse {
                    call_id: Id::new("toolu_1").unwrap(),
                    tool: Name::new("shell").unwrap(),
                    arguments: Content::new(r#"{"cmd":"ls"}"#).unwrap(),
                    artefact: None,
                },
            ])
            .unwrap(),
            Provenance::Model,
        )
        .unwrap();
        append_message(&mut request, assistant);
        append_message(
            &mut request,
            PromptMessage::new(
                PromptRole::User,
                BoundedVec::new(vec![
                    Part::ToolResult {
                        call_id: Id::new("toolu_1").unwrap(),
                        content: Content::new("a b").unwrap(),
                        is_error: false,
                    },
                    Part::Attachment(hv_contracts::ports::inference::InlineBlob::new(
                        Name::new("image/png").unwrap(),
                        InlineBytes::new(b"png".to_vec()).unwrap(),
                    )),
                ])
                .unwrap(),
                Provenance::Human,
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
        append_message(
            &mut request,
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
                Provenance::Human,
            )
            .unwrap(),
        );
        assert!(render(&request, &Plan::default()).is_err());
    }

    /// A nested schema exercising what a descriptor's schema carries:
    /// `$ref` into `$defs`, `required`, `additionalProperties`, enums,
    /// arrays of objects, defaults, bounds and a fractional number.
    const NESTED_SCHEMA: &str = r##"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "path": {"type": "string", "minLength": 1, "description": "Where."},
            "mode": {"enum": ["read", "write", null], "default": "read"},
            "ranges": {
                "type": "array",
                "items": {"$ref": "#/$defs/range"},
                "maxItems": 8
            },
            "ratio": {"type": "number", "minimum": 0.125, "exclusiveMaximum": 1},
            "options": {
                "type": "object",
                "properties": {"follow": {"type": "boolean", "default": false}},
                "additionalProperties": {"type": "integer"}
            }
        },
        "required": ["path", "ranges"],
        "additionalProperties": false,
        "$defs": {
            "range": {
                "type": "object",
                "properties": {"start": {"type": "integer"}, "end": {"type": "integer"}},
                "required": ["start"],
                "additionalProperties": false
            }
        }
    }"##;

    fn tool(name: &str, input_schema: Option<&str>) -> ToolSpec {
        ToolSpec {
            name: Name::new(name).unwrap(),
            description: Content::new(&format!("The {name} tool.")).unwrap(),
            input_schema: input_schema
                .map(|text| hv_contracts::ports::inference::ToolInputSchema::new(text).unwrap()),
        }
    }

    /// Why the rendered `body` does not carry each of `tools`' schema as
    /// written: a declared schema must arrive deep-equal to its text, and
    /// only a tool without one takes `{"type":"object"}`.
    fn schema_problems(body: &Value, tools: &[ToolSpec]) -> Vec<String> {
        let mut problems = Vec::new();
        for (index, tool) in tools.iter().enumerate() {
            let rendered = &body["tools"][index];
            if rendered["name"] != json!(tool.name) {
                problems.push(format!("tool {index} is not `{}`", tool.name));
            }
            let expected = match tool.input_schema.as_ref().map(|schema| schema.as_str()) {
                Some(text) => serde_json::from_str::<Value>(text).unwrap(),
                None => json!({"type": "object"}),
            };
            if rendered["input_schema"] != expected {
                problems.push(format!(
                    "tool `{}` carries {} instead of its schema",
                    tool.name, rendered["input_schema"]
                ));
            }
        }
        problems
    }

    fn render_tools(tools: Vec<ToolSpec>) -> Result<Value, RenderError> {
        let mut request = request();
        request.tools = tools.try_into().unwrap();
        let rendered = render(&request, &Plan::default())?;
        Ok(serde_json::from_slice(&rendered.body).unwrap())
    }

    #[test]
    fn native_inference_render_forwards_a_nested_tool_schema_verbatim() {
        let tools = vec![tool("edit", Some(NESTED_SCHEMA)), tool("shell", None)];
        let body = render_tools(tools.clone()).unwrap();
        let expected: Value = serde_json::from_str(NESTED_SCHEMA).unwrap();
        assert_eq!(body["tools"][0]["input_schema"], expected);
        assert_eq!(body["tools"][0]["description"], "The edit tool.");
        assert_eq!(
            body["tools"][0]["input_schema"]["$defs"]["range"]["required"],
            json!(["start"])
        );
        assert_eq!(
            body["tools"][0]["input_schema"]["properties"]["ratio"]["minimum"],
            0.125
        );
        assert_eq!(schema_problems(&body, &tools), Vec::<String>::new());
    }

    #[test]
    fn native_inference_render_gives_a_schemaless_tool_any_object() {
        let tools = vec![tool("shell", None)];
        let body = render_tools(tools.clone()).unwrap();
        assert_eq!(body["tools"][0]["input_schema"], json!({"type": "object"}));
        assert_eq!(schema_problems(&body, &tools), Vec::<String>::new());
    }

    #[test]
    fn native_inference_render_refuses_tool_schema_text_that_is_not_json() {
        for text in [
            "",
            "not json",
            r#"{"type":"object""#,
            r#"{"type":"object"} trailing"#,
        ] {
            let error =
                render_tools(vec![tool("shell", None), tool("edit", Some(text))]).expect_err(text);
            assert!(
                error.0.contains("tool `edit`") && error.0.contains("is not a JSON object"),
                "{text:?}: {}",
                error.0
            );
        }
    }

    #[test]
    fn native_inference_render_refuses_tool_schema_json_that_is_not_an_object() {
        for text in [
            r#"[{"type":"object"}]"#,
            "[]",
            r#""object""#,
            "42",
            "true",
            "null",
        ] {
            let error = render_tools(vec![tool("edit", Some(text))]).expect_err(text);
            assert!(
                error.0.contains("tool `edit`") && error.0.contains("is not a JSON object"),
                "{text:?}: {}",
                error.0
            );
        }
    }

    #[test]
    fn native_inference_render_schema_check_catches_a_permissive_fallback() {
        // Sabotage twin: a renderer that dropped a declared schema for the
        // permissive `{"type":"object"}` is caught by the same check the
        // round-trip test passes.
        let tools = vec![tool("edit", Some(NESTED_SCHEMA)), tool("shell", None)];
        let mut fallen_back = render_tools(tools.clone()).unwrap();
        fallen_back["tools"][0]["input_schema"] = json!({"type": "object"});
        let problems = schema_problems(&fallen_back, &tools);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("tool `edit`"), "{problems:?}");
        // A declared schema that is itself `{"type":"object"}` is forwarded
        // as declared, and the check still passes on it.
        let plain = vec![tool("edit", Some(r#"{"type":"object"}"#))];
        let body = render_tools(plain.clone()).unwrap();
        assert_eq!(schema_problems(&body, &plain), Vec::<String>::new());
    }

    // THR-CACHE-MARKS (PRD THR-FR-17; wave row 5b-11): the provider's cache
    // marks. The decision is the plan's (`cache_marks::decide`); these tests
    // hold where the render writes them.

    /// One mark, as the body carries it.
    const MARK: &[u8] = br#""cache_control":{"type":"ephemeral"}"#;

    fn marks_in(body: &[u8]) -> usize {
        body.windows(MARK.len())
            .filter(|window| *window == MARK)
            .count()
    }

    fn mark() -> Value {
        json!({"type": "ephemeral"})
    }

    /// A plan that allows `max` marks and decides nothing else.
    fn marking(max: u32) -> Plan {
        Plan {
            cache_marks: Some(max),
            ..Plan::default()
        }
    }

    /// The engine's intent for a main call, as `hv-engine` builds it.
    fn intent() -> hv_contracts::ports::inference::CacheIntent {
        serde_json::from_value(json!({
            "segment_ids": ["tools@d1", "history@t1", "turn@u1"],
            "segment_revisions": [1, 2, 1],
            "block_boundaries": [0, 1],
            "stability_class": ["frozen", "session", "turn"],
            "reuse_horizon": "turn",
            "remaining_reuse": null,
            "scope": "session",
            "retention_ceiling": "inherit_strictest",
            "deadline": null,
            "permitted_profile": null
        }))
        .unwrap()
    }

    /// Two tools, the system text, and a conversation of three messages
    /// that ends with the person's own.
    fn conversation() -> InferenceRequest {
        let mut request = request();
        request.tools = vec![tool("shell", None), tool("read", None)]
            .try_into()
            .unwrap();
        append_message(
            &mut request,
            PromptMessage::from_text(
                PromptRole::Assistant,
                Content::new("an answer").unwrap(),
                Provenance::Model,
            ),
        );
        append_message(
            &mut request,
            PromptMessage::from_text(
                PromptRole::User,
                Content::new("and now?").unwrap(),
                Provenance::Human,
            ),
        );
        request
    }

    /// The marks stand where the next call reads the most: on the last tool,
    /// on the last system block, and on the last block of the conversation.
    /// No other block is marked.
    // req: THR-FR-17
    #[test]
    fn the_marks_stand_on_the_last_tool_the_last_system_block_and_the_conversations_last_block() {
        let rendered = render(&conversation(), &marking(4)).unwrap();
        let marked = rendered.marked_body.expect("a marked twin");
        let body: Value = serde_json::from_slice(&marked).unwrap();
        assert_eq!(
            body["tools"][1]["cache_control"],
            mark(),
            "OBSERVED the last tool {}; EXPECTED it marked",
            body["tools"][1]
        );
        assert!(
            body["tools"][0].get("cache_control").is_none(),
            "OBSERVED the first tool marked: {}",
            body["tools"][0]
        );
        assert_eq!(
            body["system"][0]["cache_control"],
            mark(),
            "OBSERVED the last system block {}; EXPECTED it marked",
            body["system"][0]
        );
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 3);
        let last = &messages[2]["content"][0];
        assert_eq!(last["text"], "and now?");
        assert_eq!(
            last["cache_control"],
            mark(),
            "OBSERVED the conversation's last block {last}; EXPECTED it marked"
        );
        assert_eq!(
            marks_in(&marked),
            3,
            "OBSERVED {} marks in the marked twin; EXPECTED 3 (one tool, one system block, one conversation block)",
            marks_in(&marked)
        );
        assert_eq!(
            marks_in(&rendered.body),
            0,
            "the body itself carries a mark"
        );
    }

    /// m5: with no mark decision the body is byte for byte the body the
    /// route sent before it knew of marks: the bytes are written out here as
    /// the line 222fa2c2a278 rendered this request. An intent on the request
    /// changes no byte by itself: only the plan's decision marks.
    // req: THR-FR-17
    #[test]
    fn without_a_mark_decision_the_body_is_byte_for_byte_the_body_sent_before_marks_existed() {
        const BEFORE: &str = concat!(
            r#"{"model":"claude-sonnet-4-6","#,
            r#""system":[{"text":"be brief","type":"text"}],"#,
            r#""messages":[{"role":"user","content":[{"text":"go","type":"text"}]}],"#,
            r#""stream":true}"#
        );
        let plain = render(&request(), &Plan::default()).unwrap();
        assert_eq!(
            String::from_utf8(plain.body.clone()).unwrap(),
            BEFORE,
            "the unmarked body is not the body sent before marks existed"
        );
        assert_eq!(plain.marked_body, None, "no mark decision, and yet a twin");
        let mut with_intent = request();
        with_intent.cache_intent = Some(intent());
        let rendered = render(&with_intent, &Plan::default()).unwrap();
        assert_eq!(
            String::from_utf8(rendered.body).unwrap(),
            BEFORE,
            "an intent alone changed the body"
        );
        assert_eq!(rendered.marked_body, None);
        // And when marks ARE decided, the body is still those bytes: the
        // marks are in the twin alone.
        let decided = render(&request(), &marking(4)).unwrap();
        assert_eq!(
            String::from_utf8(decided.body).unwrap(),
            BEFORE,
            "a mark decision changed the body itself"
        );
        assert!(decided.marked_body.is_some());
    }

    /// m3: the marks ride in a twin beside the body. The body is byte for
    /// byte the body the same request renders to with no mark decision, and
    /// the twin with its marks taken out is that body too: a mark adds one
    /// member to a block and changes nothing else.
    // req: THR-FR-17
    #[test]
    fn the_marked_twin_rides_beside_a_body_that_never_carries_a_mark() {
        let request = conversation();
        let plain = render(&request, &Plan::default()).unwrap();
        let decided = render(&request, &marking(4)).unwrap();
        assert_eq!(
            decided.body, plain.body,
            "a mark decision changed the body itself"
        );
        let marked = decided.marked_body.expect("a marked twin");
        assert_ne!(marked, plain.body, "the twin carries no mark");
        let with_comma: Vec<u8> = [b",".as_slice(), MARK].concat();
        let mut stripped = marked.clone();
        while let Some(at) = stripped
            .windows(with_comma.len())
            .position(|window| window == with_comma.as_slice())
        {
            stripped.drain(at..at + with_comma.len());
        }
        assert_eq!(
            stripped, plain.body,
            "the twin differs from the body by more than its marks"
        );
    }

    /// A replayed reasoning block is custody's bytes, forwarded verbatim, and
    /// the provider takes no mark on it: the conversation's mark stands on
    /// the nearest block before it that may carry one, and the stored bytes
    /// are in the body unchanged.
    // req: THR-FR-17
    #[test]
    fn a_replayed_reasoning_block_is_never_marked_and_the_mark_stands_on_the_block_before_it() {
        let stored =
            br#"{ "type":"thinking", "thinking":"plan \u00e9", "signature":"c2ln==" }"#.to_vec();
        let mut request = request();
        let assistant = PromptMessage::new(
            PromptRole::Assistant,
            BoundedVec::new(vec![
                Part::Text {
                    text: Content::new("I look first").unwrap(),
                },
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
                    artefact: None,
                },
            ])
            .unwrap(),
            Provenance::Model,
        )
        .unwrap();
        append_message(&mut request, assistant);
        // Parts: 0 system, 1 user text, 2 assistant text, 3 reasoning.
        let mut plan = marking(4);
        plan.held.insert(3, stored.clone());
        let rendered = render(&request, &plan).unwrap();
        let marked = rendered.marked_body.expect("a marked twin");
        assert!(
            marked
                .windows(stored.len())
                .any(|window| window == stored.as_slice()),
            "the stored block is not in the marked twin byte for byte"
        );
        let body: Value = serde_json::from_slice(&marked).unwrap();
        let content = body["messages"][1]["content"].as_array().unwrap();
        assert_eq!(content.len(), 2);
        assert_eq!(content[1]["type"], "thinking");
        assert!(
            content[1].get("cache_control").is_none(),
            "OBSERVED the reasoning block marked: {}",
            content[1]
        );
        assert_eq!(
            content[0]["cache_control"],
            mark(),
            "OBSERVED the block before the reasoning block {}; EXPECTED the conversation's mark on it",
            content[0]
        );
        // The system block is marked too; there is no tool.
        assert_eq!(marks_in(&marked), 2);
    }

    /// The render writes no more marks than the decision allows, and spends
    /// them in this order: the conversation's last block, the last system
    /// block, the last tool.
    // req: THR-FR-17
    #[test]
    fn no_more_marks_are_written_than_the_decision_allows() {
        let request = conversation();
        let twin = |max: u32| -> Value {
            let rendered = render(&request, &marking(max)).unwrap();
            serde_json::from_slice(&rendered.marked_body.expect("a marked twin")).unwrap()
        };
        let one = twin(1);
        assert_eq!(one["messages"][2]["content"][0]["cache_control"], mark());
        assert!(one["system"][0].get("cache_control").is_none());
        assert!(one["tools"][1].get("cache_control").is_none());
        let two = twin(2);
        assert_eq!(two["messages"][2]["content"][0]["cache_control"], mark());
        assert_eq!(two["system"][0]["cache_control"], mark());
        assert!(two["tools"][1].get("cache_control").is_none());
        let none = render(&request, &marking(0)).unwrap();
        assert_eq!(marks_in(&none.body), 0);
        assert_eq!(none.marked_body, None, "no mark allowed, and yet a twin");
    }
}
