//! The native route's pre-dispatch validator (BEY-7522 wave 1 PR 3).
//!
//! Everything here runs before any upstream byte. A refusal is one row of
//! the port's closed `InferenceRefusal` set with the control or part that
//! caused it; the order of the checks below is the order a request meets
//! them, so the same request always gets the same answer:
//!
//! 1. **Route.** Wave 1 serves the Claude family's native route only: a
//!    model of another pool is `reasoning_route_unavailable`. A daemon without
//!    an Anthropic-native account returns `no_account_connected`.
//! 2. **Catalogue revision.** A request that sets a control and names a
//!    revision other than the served one is `control_unsupported_by_model`
//!    (PR 2b's `model_catalog::request_controls_revision_matches`; a request
//!    that sets no control is not refused for its revision). A request that
//!    sets a control for a model the catalogue does not serve is refused the
//!    same way.
//! 3. **Controls,** in `Control` order, against the served catalogue entry
//!    ([`super::catalog`]): a control the route does not carry is
//!    `control_unsupported_by_route`; one a cited cell says the model
//!    rejects, or a value outside its declared range or ladder, is
//!    `control_unsupported_by_model`; one the catalogue cannot cite is
//!    stripped as `catalogue_unknown`, never defaulted; family options are
//!    checked against the declared list (`family_options_invalid`).
//! 4. **Reasoning parts.** Each `Part::Reasoning` replays only when custody
//!    holds its block for the same served model, engine kind, scope,
//!    principal and custody session. With no session every reasoning part
//!    is unavailable (fail closed). The **open turn** is the last assistant
//!    message whose tool calls have results in this request: an unavailable
//!    block there refuses the whole request (`reasoning_block_unavailable`
//!    with its `part_index`), because the provider would reject the turn;
//!    in a closed turn the part is forwarded without, disposition `refused`.
//! 5. **Tool results.** Every tool call has exactly one result in the user
//!    turn right after it, and every result answers a call of the turn right
//!    before it; otherwise `request_invalid` with the closed detail
//!    [`TOOL_RESULT_UNPAIRED`] (VIBE-3628).

use std::collections::BTreeMap;

use hv_contracts::ident::Name;
use hv_contracts::ports::inference::{
    Control, Effort, FamilyOptionSpec, InferenceRefusal, InferenceRequest, OptionKind,
    OptionScalar, Part, PromptMessage, PromptRole, ReasoningDisposition, RequestControls,
    ServiceTier, StripReason, StrippedControl,
};

use super::catalog::{Entry, Verdict, ROUTE_CONTROLS};
use crate::reasoning_custody::{CustodyKey, CustodyLookupError};

type CustodyLookup<'a> =
    dyn FnMut(&str, &CustodyKey) -> Result<Option<Vec<u8>>, CustodyLookupError> + 'a;

/// The pool whose native route wave 1 serves.
pub const NATIVE_POOL: &str = "claude";

/// The detail word of a request refused because it names no output limit
/// the route can send (VIBE-3433). The Anthropic Messages wire requires
/// `max_tokens` of every request, and Throttle fills in nothing a request
/// leaves unset: such a request is refused here, never sent to be rejected
/// by the provider. A closed word; nothing follows it.
pub const OUTPUT_LIMIT_REQUIRED: &str = "output_limit_required";

/// The detail word of a request whose tool results do not pair with its
/// tool calls (VIBE-3628): an assistant turn's tool call without exactly one
/// result in the user turn right after it, or a result for a call that turn
/// did not make. The provider refuses such a request ("tool_use ids were
/// found without tool_result blocks immediately after"), after a paid
/// dispatch; Throttle refuses it here, before any upstream byte. A closed
/// word; nothing follows it.
pub const TOOL_RESULT_UNPAIRED: &str = "tool_result_unpaired";

/// What the validator needs from the daemon.
#[derive(Clone, Copy, Debug)]
pub struct Env<'a> {
    /// PR 2b's verdict on the request's catalogue revision
    /// (`model_catalog::request_controls_revision_matches`).
    pub revision: Result<(), InferenceRefusal>,
    /// Whether any configured account can serve the native route.
    pub native_account: bool,
    /// The authenticated principal (`local:<uid>`).
    pub principal: &'a str,
}

/// A refusal before dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The row.
    pub refusal: InferenceRefusal,
    /// The control that caused it.
    pub control: Option<Control>,
    /// The part that caused it: its index among every part of every message.
    pub part_index: Option<u32>,
    /// Why, for a person. Never says whether a reasoning block exists.
    pub detail: String,
}

impl Refusal {
    fn control(refusal: InferenceRefusal, control: Control, detail: impl Into<String>) -> Self {
        Self {
            refusal,
            control: Some(control),
            part_index: None,
            detail: detail.into(),
        }
    }
}

/// What the validator decided for an admissible request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The controls the request set that the render forwards, in order.
    pub forwarded: Vec<Control>,
    /// Controls withheld before dispatch, with their reason.
    pub stripped: Vec<StrippedControl>,
    /// One disposition per reasoning part, in request order.
    pub reasoning: Vec<ReasoningDisposition>,
    /// The bytes to replay, by part index, for every forwarded reasoning part.
    pub held: BTreeMap<u32, Vec<u8>>,
    /// The concrete effort level to send (`hyperthink` resolved to the
    /// family maximum); `None` when unset or stripped.
    pub effort: Option<Effort>,
    /// The model id the provider is called with, from the catalogue entry;
    /// `None` when the request sets no control and the catalogue does not
    /// serve the model (the request's own model is sent).
    pub upstream_model: Option<String>,
    /// The most cache marks the render writes into the body
    /// ([`super::cache_marks::decide`]); `None` when it writes none.
    pub cache_marks: Option<u32>,
}

/// The controls `controls` sets, in `Control` order.
pub fn set_controls(controls: &RequestControls) -> Vec<Control> {
    let mut set = Vec::new();
    let mut mark = |present: bool, control: Control| {
        if present {
            set.push(control);
        }
    };
    mark(controls.effort.is_some(), Control::Effort);
    mark(controls.thinking_budget.is_some(), Control::ThinkingBudget);
    mark(
        controls.reasoning_summary.is_some(),
        Control::ReasoningSummary,
    );
    mark(controls.verbosity.is_some(), Control::Verbosity);
    mark(
        controls.temperature_milli.is_some(),
        Control::TemperatureMilli,
    );
    mark(controls.top_p_milli.is_some(), Control::TopPMilli);
    mark(controls.top_k.is_some(), Control::TopK);
    mark(
        controls.max_output_tokens.is_some(),
        Control::MaxOutputTokens,
    );
    mark(!controls.stop.is_empty(), Control::Stop);
    mark(controls.tool_choice.is_some(), Control::ToolChoice);
    mark(
        controls.parallel_tool_calls.is_some(),
        Control::ParallelToolCalls,
    );
    mark(controls.response_format.is_some(), Control::ResponseFormat);
    mark(controls.service_tier.is_some(), Control::ServiceTier);
    mark(!controls.betas.is_empty(), Control::Betas);
    mark(!controls.family_options.is_empty(), Control::FamilyOptions);
    set
}

/// The index of the open turn's message: the last assistant message, when it
/// carries a tool call that a later message of this request answers.
pub fn open_turn(messages: &[PromptMessage]) -> Option<usize> {
    let last = messages
        .iter()
        .rposition(|message| message.role == PromptRole::Assistant)?;
    let calls: Vec<&str> = messages[last]
        .parts()
        .iter()
        .filter_map(|part| match part {
            Part::ToolUse { call_id, .. } => Some(call_id.as_str()),
            _ => None,
        })
        .collect();
    if calls.is_empty() {
        return None;
    }
    let answered = messages[last + 1..].iter().any(|message| {
        let by_role = matches!(
            &message.role,
            PromptRole::Tool { call_id, .. } if calls.contains(&call_id.as_str())
        );
        let by_part = message.parts().iter().any(|part| {
            matches!(part, Part::ToolResult { call_id, .. } if calls.contains(&call_id.as_str()))
        });
        by_role || by_part
    });
    answered.then_some(last)
}

/// Validate `request` against the served catalogue `entry` (`None` when the
/// catalogue does not serve the model) and resolve its reasoning parts
/// through `lookup` (custody: the stored bytes, `None`, or a typed digest
/// mismatch).
pub fn plan(
    request: &InferenceRequest,
    env: &Env<'_>,
    entry: Option<&Entry>,
    lookup: &mut CustodyLookup<'_>,
) -> Result<Plan, Refusal> {
    if request.model.pool.as_str() != NATIVE_POOL {
        return Err(Refusal {
            refusal: InferenceRefusal::ReasoningRouteUnavailable,
            control: None,
            part_index: None,
            detail: format!(
                "pool `{}` has no native route on this daemon; wave 1 serves `{NATIVE_POOL}`",
                request.model.pool.as_str()
            ),
        });
    }
    if !env.native_account {
        return Err(Refusal {
            refusal: InferenceRefusal::NoAccountConnected,
            control: None,
            part_index: None,
            detail: "No account connected. Run hyper inference account connect claude.".to_owned(),
        });
    }
    let controls = &request.controls;
    let set = set_controls(controls);
    if let Err(refusal) = env.revision {
        return Err(Refusal {
            refusal,
            control: set.first().copied(),
            part_index: None,
            detail: format!(
                "catalogue revision {} is not the one this daemon serves; read the catalogue again",
                request.catalog_revision.0
            ),
        });
    }
    let mut plan = Plan {
        upstream_model: entry.map(|entry| entry.upstream_model.clone()),
        cache_marks: super::cache_marks::decide(request, entry),
        ..Plan::default()
    };
    if let Some(first) = set.first() {
        let Some(entry) = entry else {
            return Err(Refusal::control(
                InferenceRefusal::ControlUnsupportedByModel,
                *first,
                format!(
                    "the catalogue does not serve `{}`",
                    request.model.model.as_str()
                ),
            ));
        };
        for control in &set {
            let control = *control;
            if !ROUTE_CONTROLS.contains(&control) {
                return Err(Refusal::control(
                    InferenceRefusal::ControlUnsupportedByRoute,
                    control,
                    format!("the Anthropic-native route does not carry `{control}`"),
                ));
            }
            if control == Control::ServiceTier
                && !matches!(
                    controls.service_tier,
                    Some(ServiceTier::Auto | ServiceTier::Standard)
                )
            {
                return Err(Refusal::control(
                    InferenceRefusal::ControlUnsupportedByRoute,
                    control,
                    "the Anthropic-native route carries only the `auto` and `standard` service tiers",
                ));
            }
            if control == Control::FamilyOptions {
                check_family_options(controls, &entry.controls.family_options)?;
                plan.forwarded.push(control);
                continue;
            }
            match entry.verdict(control) {
                Verdict::Takes => {}
                Verdict::Refuses => {
                    return Err(Refusal::control(
                        InferenceRefusal::ControlUnsupportedByModel,
                        control,
                        format!(
                            "`{}` does not take `{control}`",
                            request.model.model.as_str()
                        ),
                    ));
                }
                Verdict::Unknown => {
                    plan.stripped.push(StrippedControl {
                        control,
                        item: None,
                        reason: StripReason::CatalogueUnknown,
                        policy: Name::new("catalogue.model_controls").expect("a static token"),
                    });
                    continue;
                }
            }
            check_range(controls, entry, control)?;
            if control == Control::Effort {
                plan.effort = Some(resolve_effort(controls, entry)?);
            }
            plan.forwarded.push(control);
        }
    }
    // The provider requires an output limit of every Messages request. A
    // request that set none, or whose limit was stripped because the
    // catalogue row does not declare the control, cannot be rendered into a
    // body the provider accepts (VIBE-3433).
    if !plan.forwarded.contains(&Control::MaxOutputTokens) {
        return Err(Refusal::control(
            InferenceRefusal::RequestInvalid,
            Control::MaxOutputTokens,
            OUTPUT_LIMIT_REQUIRED,
        ));
    }
    if !tool_results_pair(&request.messages) {
        return Err(Refusal {
            refusal: InferenceRefusal::RequestInvalid,
            control: None,
            part_index: None,
            detail: TOOL_RESULT_UNPAIRED.to_owned(),
        });
    }
    resolve_reasoning(request, env, lookup, &mut plan)?;
    Ok(plan)
}

/// Whether every tool call of `messages` has exactly one result in the user
/// turn right after it, and every result answers a call of the assistant
/// turn right before it (VIBE-3628; the provider's rule on its page "Handle
/// tool calls", read 21 Nov 2026: one `tool_result` for each `tool_use`, and
/// the results "must immediately follow" the message that makes the calls).
///
/// Turns are grouped as the render groups them: adjacent messages of one
/// wire role join, a Tool-role message is a user turn, and a system message
/// is set apart without ending a turn. A result is either shape: a Tool-role
/// message names its call, and a `Part::ToolResult` names its call inside any
/// user-turn message.
pub fn tool_results_pair(messages: &[PromptMessage]) -> bool {
    // (is assistant, the calls an assistant turn makes or the results a
    // user turn holds, in order).
    let mut turns: Vec<(bool, Vec<&str>)> = Vec::new();
    for message in messages {
        let assistant = match &message.role {
            PromptRole::System => continue,
            PromptRole::Assistant => true,
            _ => false,
        };
        let mut ids: Vec<&str> = Vec::new();
        if let PromptRole::Tool { call_id, .. } = &message.role {
            ids.push(call_id.as_str());
        }
        for part in message.parts() {
            match part {
                Part::ToolUse { call_id, .. } if assistant => ids.push(call_id.as_str()),
                Part::ToolResult { call_id, .. } if !assistant => ids.push(call_id.as_str()),
                _ => {}
            }
        }
        match turns.last_mut() {
            Some((role, held)) if *role == assistant => held.extend(ids),
            _ => turns.push((assistant, ids)),
        }
    }
    let mut made: &[&str] = &[];
    for (assistant, ids) in &turns {
        if *assistant {
            if !made.is_empty() {
                // The calls before this turn had no user turn after them.
                return false;
            }
            made = ids;
            continue;
        }
        let mut answered = ids.clone();
        answered.sort_unstable();
        let mut calls = made.to_vec();
        calls.sort_unstable();
        if answered != calls {
            return false;
        }
        made = &[];
    }
    made.is_empty()
}

/// The concrete level for a set effort: `hyperthink` is the entry's family
/// maximum; any other level must be on its ladder.
fn resolve_effort(controls: &RequestControls, entry: &Entry) -> Result<Effort, Refusal> {
    let refuse = |detail: &str| {
        Refusal::control(
            InferenceRefusal::ControlUnsupportedByModel,
            Control::Effort,
            detail,
        )
    };
    let Some(level) = controls.effort else {
        return Err(refuse("no effort is set"));
    };
    if level == Effort::Hyperthink {
        return entry
            .family_max()
            .ok_or_else(|| refuse("the model has no family maximum"));
    }
    if entry.ladder().contains(&level) {
        Ok(level)
    } else {
        Err(refuse("the effort level is not on the model's ladder"))
    }
}

fn check_range(controls: &RequestControls, entry: &Entry, control: Control) -> Result<(), Refusal> {
    let ranges = &entry.controls.ranges;
    let within = |value: Option<u64>, range: Option<(u64, u64)>| match (value, range) {
        (Some(value), Some((min, max))) => value >= min && value <= max,
        _ => true,
    };
    let widen = |range: Option<hv_contracts::ports::inference::ControlRange<u32>>| {
        range.map(|range| (u64::from(range.min), u64::from(range.max)))
    };
    let ok = match control {
        Control::TemperatureMilli => within(
            controls.temperature_milli.map(u64::from),
            widen(ranges.temperature_milli),
        ),
        Control::TopPMilli => within(
            controls.top_p_milli.map(u64::from),
            widen(ranges.top_p_milli),
        ),
        Control::TopK => within(controls.top_k.map(u64::from), widen(ranges.top_k)),
        Control::ThinkingBudget => within(
            controls.thinking_budget,
            ranges.thinking_budget.map(|range| (range.min, range.max)),
        ),
        Control::MaxOutputTokens => within(
            controls.max_output_tokens,
            ranges.max_output_tokens.map(|range| (range.min, range.max)),
        ),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(Refusal::control(
            InferenceRefusal::ControlUnsupportedByModel,
            control,
            format!("`{control}` is outside the model's declared range"),
        ))
    }
}

fn check_family_options(
    controls: &RequestControls,
    declared: &[FamilyOptionSpec],
) -> Result<(), Refusal> {
    let refuse = |detail: String| {
        Refusal::control(
            InferenceRefusal::FamilyOptionsInvalid,
            Control::FamilyOptions,
            detail,
        )
    };
    let mut seen: Vec<&str> = Vec::new();
    for (name, value) in controls.family_options.iter() {
        if seen.contains(&name.as_str()) {
            return Err(refuse(format!(
                "family option `{}` is repeated",
                name.as_str()
            )));
        }
        seen.push(name.as_str());
        let Some(spec) = declared.iter().find(|spec| spec.name == *name) else {
            return Err(refuse(format!(
                "family option `{}` is not declared for this model",
                name.as_str()
            )));
        };
        let in_bounds = |number: i64| {
            spec.min.is_none_or(|min| number >= min) && spec.max.is_none_or(|max| number <= max)
        };
        let fits = match (spec.kind, value) {
            (OptionKind::Bool, OptionScalar::Bool(_)) => true,
            (OptionKind::Integer, OptionScalar::Integer(number)) => in_bounds(*number),
            (OptionKind::Milli, OptionScalar::Milli(number)) => in_bounds(i64::from(*number)),
            (OptionKind::Name, OptionScalar::Name(choice)) => spec.choices.contains(choice),
            _ => false,
        };
        if !fits {
            return Err(refuse(format!(
                "family option `{}` is outside its declaration",
                name.as_str()
            )));
        }
    }
    Ok(())
}

fn resolve_reasoning(
    request: &InferenceRequest,
    env: &Env<'_>,
    lookup: &mut CustodyLookup<'_>,
    plan: &mut Plan,
) -> Result<(), Refusal> {
    let open = open_turn(&request.messages);
    let mut part_index: u32 = 0;
    for (message_index, message) in request.messages.iter().enumerate() {
        for part in message.parts() {
            let index = part_index;
            part_index = part_index.saturating_add(1);
            let Part::Reasoning {
                origin,
                scope,
                block_ref,
                ..
            } = part
            else {
                continue;
            };
            let held = match (&request.session, message.role == PromptRole::Assistant) {
                (Some(session), true) => {
                    let key = CustodyKey {
                        served_model: origin.served_model.model.as_str().to_owned(),
                        engine: origin.engine,
                        scope: scope
                            .as_ref()
                            .map(|scope| scope.as_str().to_owned())
                            .unwrap_or_default(),
                        principal: env.principal.to_owned(),
                        session: session.as_str().to_owned(),
                    };
                    match lookup(block_ref.as_str(), &key) {
                        Ok(bytes) => bytes,
                        Err(CustodyLookupError::DigestMismatch { block_ref }) => {
                            return Err(Refusal {
                                refusal: InferenceRefusal::ReasoningBlockUnavailable,
                                control: None,
                                part_index: Some(index),
                                detail: format!(
                                    "custody_digest_mismatch for block_ref `{block_ref}`"
                                ),
                            });
                        }
                    }
                }
                // No custody session (fail closed), or a reasoning part
                // outside an assistant message, which no provider replays.
                _ => None,
            };
            match held {
                Some(bytes) => {
                    plan.held.insert(index, bytes);
                    plan.reasoning
                        .push(ReasoningDisposition::ForwardedVerbatim {
                            block_ref: block_ref.clone(),
                        });
                }
                None if open == Some(message_index) => {
                    return Err(Refusal {
                        refusal: InferenceRefusal::ReasoningBlockUnavailable,
                        control: None,
                        part_index: Some(index),
                        detail: "a reasoning block of the open turn cannot be replayed".to_owned(),
                    });
                }
                None => plan.reasoning.push(ReasoningDisposition::Refused {
                    block_ref: block_ref.clone(),
                    reason: InferenceRefusal::ReasoningBlockUnavailable,
                }),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_inference::catalog::tests::built;
    use hv_contracts::ident::{BoundedVec, Content, Id};
    use hv_contracts::model::{Engine, ModelRef, ReasoningForm};
    use hv_contracts::ports::inference::{Provenance, ReasoningOrigin, ToolChoice, Verbosity};

    fn name(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    fn model(pool: &str, model: &str) -> ModelRef {
        ModelRef {
            pool: name(pool),
            model: name(model),
            effort: None,
        }
    }

    fn provenance(role: &PromptRole) -> Provenance {
        if *role == PromptRole::Assistant {
            Provenance::Model
        } else {
            Provenance::Human
        }
    }

    fn text(role: PromptRole, body: &str) -> PromptMessage {
        let provenance = provenance(&role);
        PromptMessage::from_text(role, Content::new(body).unwrap(), provenance)
    }

    fn message(role: PromptRole, parts: Vec<Part>) -> PromptMessage {
        let provenance = provenance(&role);
        PromptMessage::new(role, BoundedVec::new(parts).unwrap(), provenance).unwrap()
    }

    fn reasoning(block_ref: &str) -> Part {
        Part::Reasoning {
            form: ReasoningForm::Opaque,
            origin: ReasoningOrigin {
                served_model: model("claude", "claude-sonnet-4-6"),
                family: name("claude"),
                engine: Engine::Native,
                response_id: None,
            },
            scope: None,
            block_ref: Id::new(block_ref).unwrap(),
            bytes: 64,
            artefact: None,
        }
    }

    fn tool_use(call: &str) -> Part {
        Part::ToolUse {
            call_id: Id::new(call).unwrap(),
            tool: name("shell"),
            arguments: Content::new("{}").unwrap(),
            artefact: None,
        }
    }

    fn tool_result(call: &str) -> Part {
        Part::ToolResult {
            call_id: Id::new(call).unwrap(),
            content: Content::new("ok").unwrap(),
            is_error: false,
        }
    }

    fn request(messages: Vec<PromptMessage>) -> InferenceRequest {
        let mut request: InferenceRequest = serde_json::from_value(serde_json::json!({
            "operation_id": "018f6b1e-7c3a-7d4e-9f00-0123456789ab",
            "request_class": "main",
            "model": {"pool": "claude", "model": "claude-sonnet-4-6", "effort": null},
            "messages": [{"role": "user", "text": "go"}],
            "tools": [],
            "controls": {"effort": null, "thinking_budget": null, "reasoning_summary": null,
                "verbosity": null, "temperature_milli": null, "top_p_milli": null, "top_k": null,
                "max_output_tokens": 4096, "stop": [], "tool_choice": null,
                "parallel_tool_calls": null, "response_format": null, "service_tier": null,
                "betas": [], "family_options": []},
            "catalog_revision": 7,
            "session": "rk_session_1"
        }))
        .unwrap();
        request.messages = messages.try_into().unwrap();
        request
    }

    fn env() -> Env<'static> {
        Env {
            revision: Ok(()),
            native_account: true,
            principal: "local:1000",
        }
    }

    fn entry_for(request: &InferenceRequest) -> Entry {
        built(request.model.model.as_str(), 64_000)
    }

    fn run(request: &InferenceRequest, held: &[&str]) -> (Result<Plan, Refusal>, Vec<CustodyKey>) {
        let mut asked = Vec::new();
        let entry = entry_for(request);
        let result = plan(request, &env(), Some(&entry), &mut |block_ref, key| {
            asked.push(key.clone());
            Ok(held
                .contains(&block_ref)
                .then(|| block_ref.as_bytes().to_vec()))
        });
        (result, asked)
    }

    #[test]
    fn native_inference_validator_names_a_custody_digest_mismatch() {
        let request = request(vec![
            text(PromptRole::User, "go"),
            message(
                PromptRole::Assistant,
                vec![Part::Reasoning {
                    form: hv_contracts::model::ReasoningForm::Opaque,
                    origin: ReasoningOrigin {
                        served_model: model("claude", "claude-sonnet-4-6"),
                        family: name("claude"),
                        engine: Engine::Native,
                        response_id: None,
                    },
                    scope: None,
                    block_ref: Id::new("rb_digest_mismatch").unwrap(),
                    bytes: 1,
                    artefact: None,
                }],
            ),
            text(PromptRole::User, "next"),
        ]);
        let entry = entry_for(&request);
        let refused = plan(&request, &env(), Some(&entry), &mut |block_ref, _| {
            Err(CustodyLookupError::DigestMismatch {
                block_ref: block_ref.to_owned(),
            })
        })
        .unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ReasoningBlockUnavailable);
        assert_eq!(refused.part_index, Some(1));
        assert!(
            refused.detail.contains("custody_digest_mismatch"),
            "observed refusal detail: {}",
            refused.detail
        );
        assert!(
            refused.detail.contains("rb_digest_mismatch"),
            "observed refusal detail: {}",
            refused.detail
        );
    }

    #[test]
    fn native_inference_validator_refuses_another_family_and_a_daemon_without_a_native_account() {
        let mut other = request(vec![text(PromptRole::User, "go")]);
        other.model = model("codex", "gpt-6");
        let refused = plan(&other, &env(), None, &mut |_, _| Ok(None)).unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ReasoningRouteUnavailable);
        let plain = request(vec![text(PromptRole::User, "go")]);
        let entry = entry_for(&plain);
        let refused = plan(
            &plain,
            &Env {
                native_account: false,
                ..env()
            },
            Some(&entry),
            &mut |_, _| Ok(None),
        )
        .unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::NoAccountConnected);
    }

    #[test]
    fn native_inference_validator_applies_the_catalogue_revision_verdict() {
        let mut stale = request(vec![text(PromptRole::User, "go")]);
        stale.controls.max_output_tokens = Some(64);
        let entry = entry_for(&stale);
        let refused = plan(
            &stale,
            &Env {
                revision: Err(InferenceRefusal::ControlUnsupportedByModel),
                ..env()
            },
            Some(&entry),
            &mut |_, _| Ok(None),
        )
        .unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ControlUnsupportedByModel);
        assert_eq!(refused.control, Some(Control::MaxOutputTokens));
        // A model the catalogue does not serve takes no control.
        let refused = plan(&stale, &env(), None, &mut |_, _| Ok(None)).unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ControlUnsupportedByModel);
        // With no control set, neither of those refuses. Such a request
        // names no output limit, and that refuses it (VIBE-3433): before
        // that rule it was admitted and the request's own model was sent.
        let mut plain = request(vec![text(PromptRole::User, "go")]);
        plain.controls.max_output_tokens = None;
        let refused = plan(&plain, &env(), None, &mut |_, _| Ok(None)).unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::RequestInvalid);
        assert_eq!(refused.control, Some(Control::MaxOutputTokens));
        assert_eq!(refused.detail, OUTPUT_LIMIT_REQUIRED);
    }

    #[test]
    fn native_inference_validator_splits_route_model_and_unknown_controls() {
        // Not carried by the route at all.
        let mut verbose = request(vec![text(PromptRole::User, "go")]);
        verbose.controls.verbosity = Some(Verbosity::Low);
        let refused = run(&verbose, &[]).0.unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ControlUnsupportedByRoute);
        assert_eq!(refused.control, Some(Control::Verbosity));
        // A tier the route does not carry.
        let mut flex = request(vec![text(PromptRole::User, "go")]);
        flex.controls.service_tier = Some(ServiceTier::Flex);
        assert_eq!(
            run(&flex, &[]).0.unwrap_err().refusal,
            InferenceRefusal::ControlUnsupportedByRoute
        );
        // Haiku: a cited cell says it rejects effort.
        let mut haiku = request(vec![text(PromptRole::User, "go")]);
        haiku.model = model("claude", "claude-haiku-4-5");
        haiku.controls.effort = Some(Effort::High);
        let refused = run(&haiku, &[]).0.unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ControlUnsupportedByModel);
        assert_eq!(refused.control, Some(Control::Effort));
        // Taken controls are forwarded in order; uncited ones are stripped.
        let mut ok = request(vec![text(PromptRole::User, "go")]);
        ok.controls.max_output_tokens = Some(256);
        ok.controls.parallel_tool_calls = Some(false);
        ok.controls.tool_choice = Some(ToolChoice::Auto);
        ok.controls.betas = BoundedVec::new(vec![name("context-1m-2025-08-07")]).unwrap();
        let plan = run(&ok, &[]).0.unwrap();
        assert_eq!(
            plan.forwarded,
            vec![Control::MaxOutputTokens, Control::ParallelToolCalls]
        );
        let stripped: Vec<Control> = plan.stripped.iter().map(|entry| entry.control).collect();
        assert_eq!(stripped, vec![Control::ToolChoice, Control::Betas]);
        assert!(plan
            .stripped
            .iter()
            .all(|entry| entry.reason == StripReason::CatalogueUnknown));
        assert_eq!(plan.upstream_model.as_deref(), Some("claude-sonnet-4-6"));
    }

    /// VIBE-3433: the Anthropic Messages wire requires an output limit, and
    /// Throttle fills in nothing a request leaves unset. A request that names
    /// none is refused before dispatch with the typed row and a closed
    /// detail word; the same request with a limit is admitted and forwards
    /// it.
    #[test]
    fn native_inference_validator_refuses_a_request_with_no_output_limit() {
        let mut plain = request(vec![text(PromptRole::User, "go")]);
        plain.controls.max_output_tokens = None;
        let refused = run(&plain, &[])
            .0
            .expect_err("a request with no output limit is not dispatched");
        assert_eq!(refused.refusal, InferenceRefusal::RequestInvalid);
        assert_eq!(refused.control, Some(Control::MaxOutputTokens));
        assert_eq!(refused.detail, "output_limit_required");
        let mut limited = plain.clone();
        limited.controls.max_output_tokens = Some(4096);
        let plan = run(&limited, &[])
            .0
            .expect("a request with an output limit is admitted");
        assert!(plan.forwarded.contains(&Control::MaxOutputTokens));
    }

    #[test]
    fn native_inference_validator_strips_a_control_the_catalogue_cannot_cite() {
        // Opus 4.8's ladder is uncited: effort is stripped, never guessed.
        let mut opus = request(vec![text(PromptRole::User, "go")]);
        opus.model = model("claude", "claude-opus-4-8");
        opus.controls.effort = Some(Effort::Hyperthink);
        let plan = run(&opus, &[]).0.unwrap();
        assert_eq!(plan.effort, None);
        assert!(!plan.forwarded.contains(&Control::Effort));
        assert_eq!(plan.stripped.len(), 1);
        assert_eq!(plan.stripped[0].reason, StripReason::CatalogueUnknown);
    }

    #[test]
    fn native_inference_validator_resolves_hyperthink_and_checks_ranges() {
        let mut sonnet = request(vec![text(PromptRole::User, "go")]);
        sonnet.controls.effort = Some(Effort::Hyperthink);
        let entry = entry_for(&sonnet);
        assert_eq!(run(&sonnet, &[]).0.unwrap().effort, entry.family_max());
        assert!(entry.family_max().is_some());
        // The thinking budget's cited range: at least 1024.
        let mut small = request(vec![text(PromptRole::User, "go")]);
        small.controls.thinking_budget = Some(16);
        let refused = run(&small, &[]).0.unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ControlUnsupportedByModel);
        assert_eq!(refused.control, Some(Control::ThinkingBudget));
    }

    #[test]
    fn native_inference_hyperthink_forwards_the_catalogue_family_max_at_the_request_revision() {
        use hv_contracts::ports::inference::EffortLevel;

        let mut request = request(vec![text(PromptRole::User, "go")]);
        request.controls.effort = Some(Effort::Hyperthink);
        let mut entry = entry_for(&request);
        // This snapshot declares high as its maximum, rather than max.
        entry.controls.effort_levels = BoundedVec::new(vec![
            EffortLevel {
                level: Effort::Low,
                family_max: false,
            },
            EffortLevel {
                level: Effort::High,
                family_max: true,
            },
        ])
        .unwrap();
        let plan = plan(&request, &env(), Some(&entry), &mut |_, _| Ok(None)).unwrap();
        assert_eq!(plan.effort, Some(Effort::High));
        // The effort, and the output limit every admitted request names.
        assert_eq!(
            plan.forwarded,
            vec![Control::Effort, Control::MaxOutputTokens]
        );
        let rendered = super::super::render::render(&request, &plan).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&rendered.body).unwrap();
        assert_eq!(body["output_config"]["effort"], "high");

        let stale = Env {
            revision: Err(InferenceRefusal::ControlUnsupportedByModel),
            ..env()
        };
        let refused =
            super::plan(&request, &stale, Some(&entry), &mut |_, _| Ok(None)).unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ControlUnsupportedByModel);
        assert_eq!(refused.control, Some(Control::Effort));
    }

    #[test]
    fn native_inference_validator_checks_family_options_against_the_declared_list() {
        // Sonnet 4.6 declares no family option.
        let mut options = request(vec![text(PromptRole::User, "go")]);
        options.controls.family_options =
            BoundedVec::new(vec![(name("speed"), OptionScalar::Name(name("fast")))]).unwrap();
        let refused = run(&options, &[]).0.unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::FamilyOptionsInvalid);
        assert_eq!(refused.control, Some(Control::FamilyOptions));
        // Opus 4.8 declares `speed`, choice `fast`.
        options.model = model("claude", "claude-opus-4-8");
        let plan = run(&options, &[]).0.unwrap();
        // The output limit every admitted request names, and the option.
        assert_eq!(
            plan.forwarded,
            vec![Control::MaxOutputTokens, Control::FamilyOptions]
        );
        options.controls.family_options =
            BoundedVec::new(vec![(name("speed"), OptionScalar::Name(name("slow")))]).unwrap();
        assert_eq!(
            run(&options, &[]).0.unwrap_err().refusal,
            InferenceRefusal::FamilyOptionsInvalid
        );
        // The generic rule, against a declared integer option.
        let declared = [FamilyOptionSpec {
            name: name("depth"),
            kind: OptionKind::Integer,
            min: Some(1),
            max: Some(3),
            choices: BoundedVec::empty(),
        }];
        let with = |options: Vec<(Name, OptionScalar)>| RequestControls {
            family_options: BoundedVec::new(options).unwrap(),
            ..RequestControls::default()
        };
        assert!(check_family_options(
            &with(vec![(name("depth"), OptionScalar::Integer(2))]),
            &declared
        )
        .is_ok());
        assert!(check_family_options(
            &with(vec![(name("depth"), OptionScalar::Integer(9))]),
            &declared
        )
        .is_err());
        assert!(check_family_options(
            &with(vec![
                (name("depth"), OptionScalar::Integer(2)),
                (name("depth"), OptionScalar::Integer(2)),
            ]),
            &declared
        )
        .is_err());
        assert!(check_family_options(
            &with(vec![(name("depth"), OptionScalar::Bool(true))]),
            &declared
        )
        .is_err());
    }

    #[test]
    fn native_inference_open_turn_is_the_last_answered_assistant_tool_call() {
        let closed = vec![
            text(PromptRole::User, "go"),
            message(
                PromptRole::Assistant,
                vec![reasoning("rb_a"), tool_use("c1")],
            ),
            message(PromptRole::User, vec![tool_result("c1")]),
        ];
        assert_eq!(open_turn(&closed), Some(1));
        let unanswered = vec![
            text(PromptRole::User, "go"),
            message(PromptRole::Assistant, vec![tool_use("c1")]),
        ];
        assert_eq!(open_turn(&unanswered), None);
        let text_only = vec![
            text(PromptRole::User, "go"),
            text(PromptRole::Assistant, "done"),
            text(PromptRole::User, "again"),
        ];
        assert_eq!(open_turn(&text_only), None);
    }

    // req: THR-FR-04
    #[test]
    fn native_inference_open_turn_refuses_and_closed_turn_forwards_without() {
        // Parts: 0 user text, 1 reasoning (closed turn), 2 text, 3 user text,
        // 4 reasoning (open turn), 5 tool use, 6 tool result.
        let messages = vec![
            text(PromptRole::User, "go"),
            message(
                PromptRole::Assistant,
                vec![
                    reasoning("rb_closed"),
                    Part::Text {
                        text: Content::new("ok").unwrap(),
                    },
                ],
            ),
            text(PromptRole::User, "next"),
            message(
                PromptRole::Assistant,
                vec![reasoning("rb_open"), tool_use("c1")],
            ),
            message(PromptRole::User, vec![tool_result("c1")]),
        ];
        let both = request(messages.clone());
        let plan = run(&both, &["rb_closed", "rb_open"]).0.unwrap();
        assert_eq!(plan.held.keys().copied().collect::<Vec<_>>(), vec![1, 4]);
        assert!(plan
            .reasoning
            .iter()
            .all(|d| matches!(d, ReasoningDisposition::ForwardedVerbatim { .. })));
        // The closed turn's block is gone: forwarded without, refused part.
        let plan = run(&both, &["rb_open"]).0.unwrap();
        assert_eq!(plan.held.keys().copied().collect::<Vec<_>>(), vec![4]);
        assert!(matches!(
            plan.reasoning[0],
            ReasoningDisposition::Refused {
                reason: InferenceRefusal::ReasoningBlockUnavailable,
                ..
            }
        ));
        // The open turn's block is gone: the whole request is refused.
        let refused = run(&both, &["rb_closed"]).0.unwrap_err();
        assert_eq!(refused.refusal, InferenceRefusal::ReasoningBlockUnavailable);
        assert_eq!(refused.part_index, Some(4));
        assert!(!refused.detail.contains("rb_"));
    }

    #[test]
    fn native_inference_session_none_fails_closed_and_keys_carry_principal_and_session() {
        let messages = vec![
            text(PromptRole::User, "go"),
            message(
                PromptRole::Assistant,
                vec![
                    reasoning("rb_a"),
                    Part::Text {
                        text: Content::new("ok").unwrap(),
                    },
                ],
            ),
            text(PromptRole::User, "next"),
        ];
        let mut no_session = request(messages.clone());
        no_session.session = None;
        let (result, asked) = run(&no_session, &["rb_a"]);
        let plan = result.unwrap();
        assert!(plan.held.is_empty());
        assert!(asked.is_empty(), "custody is never asked without a session");
        assert!(matches!(
            plan.reasoning[0],
            ReasoningDisposition::Refused { .. }
        ));
        // With a session, custody is asked with the full key.
        let (result, asked) = run(&request(messages), &["rb_a"]);
        assert_eq!(result.unwrap().held.len(), 1);
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].principal, "local:1000");
        assert_eq!(asked[0].session, "rk_session_1");
        assert_eq!(asked[0].served_model, "claude-sonnet-4-6");
        assert_eq!(asked[0].engine, Engine::Native);
        assert_eq!(asked[0].scope, "");
    }

    fn tool_message(call: &str) -> PromptMessage {
        message(
            PromptRole::Tool {
                call_id: Id::new(call).unwrap(),
                is_error: false,
            },
            vec![Part::Text {
                text: Content::new("ok").unwrap(),
            }],
        )
    }

    fn unpaired(messages: Vec<PromptMessage>) -> bool {
        let request = request(messages);
        match run(&request, &[]).0 {
            Err(refused) => {
                refused.refusal == InferenceRefusal::RequestInvalid
                    && refused.detail == TOOL_RESULT_UNPAIRED
            }
            Ok(_) => false,
        }
    }

    /// VIBE-3628's paid shape (AT1: allow, allow, deny): the denied call's
    /// result was stored before the message that makes the call. Joined,
    /// the request answers `c3` before it is made and leaves `c3` without a
    /// result after it. Refused before any byte.
    // req: THR-FR-108
    #[test]
    fn native_inference_refuses_a_tool_result_stored_before_its_call() {
        assert!(unpaired(vec![
            text(PromptRole::User, "go"),
            message(PromptRole::Assistant, vec![tool_use("c1")]),
            tool_message("c1"),
            message(PromptRole::Assistant, vec![tool_use("c2")]),
            tool_message("c2"),
            tool_message("c3"),
            message(PromptRole::Assistant, vec![tool_use("c3")]),
        ]));
    }

    /// A call whose result is missing from the user turn right after it.
    // req: THR-FR-108
    #[test]
    fn native_inference_refuses_a_tool_call_without_its_result() {
        assert!(unpaired(vec![
            text(PromptRole::User, "go"),
            message(PromptRole::Assistant, vec![tool_use("c1"), tool_use("c2")]),
            tool_message("c1"),
            text(PromptRole::User, "and then?"),
        ]));
    }

    /// One call answered twice, once in each shape.
    // req: THR-FR-108
    #[test]
    fn native_inference_refuses_a_second_result_for_one_call() {
        assert!(unpaired(vec![
            text(PromptRole::User, "go"),
            message(PromptRole::Assistant, vec![tool_use("c1")]),
            tool_message("c1"),
            message(PromptRole::User, vec![tool_result("c1")]),
        ]));
    }

    /// A result in the first user turn, before any call was made.
    // req: THR-FR-108
    #[test]
    fn native_inference_refuses_a_result_for_a_call_never_made() {
        assert!(unpaired(vec![
            message(PromptRole::User, vec![tool_result("c9")]),
            message(PromptRole::Assistant, vec![tool_use("c1")]),
            tool_message("c1"),
        ]));
    }

    /// Parallel calls answered in BOTH shapes (a Tool-role message and a
    /// ToolResult part in a User message, the shape a denial takes), with a
    /// person's text after them: paired, admitted.
    // req: THR-FR-108
    #[test]
    fn native_inference_admits_parallel_calls_answered_in_both_shapes() {
        assert!(!unpaired(vec![
            text(PromptRole::User, "go"),
            message(PromptRole::Assistant, vec![tool_use("c1"), tool_use("c2")]),
            tool_message("c1"),
            message(PromptRole::User, vec![tool_result("c2")]),
            text(PromptRole::User, "thanks"),
        ]));
    }

    /// The engine's all-allow stored shape: one assistant message a call,
    /// each followed by its result. Paired turn by turn, admitted.
    // req: THR-FR-108
    #[test]
    fn native_inference_admits_calls_answered_one_by_one() {
        assert!(!unpaired(vec![
            text(PromptRole::User, "go"),
            message(PromptRole::Assistant, vec![tool_use("c1")]),
            tool_message("c1"),
            message(PromptRole::Assistant, vec![tool_use("c2")]),
            tool_message("c2"),
            message(PromptRole::Assistant, vec![tool_use("c3")]),
            tool_message("c3"),
        ]));
    }
}
