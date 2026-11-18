//! Spec B section 1.2 test 7 and SPEC-TOOLS PR-T1: the tool descriptor and
//! the capability port's values. The descriptor's field names are the
//! contract value `tool_descriptor_fields` plus the identity fields (PRD
//! RKT-TL-1, RKT-CF-4), with the three SPEC-TOOLS members written only when
//! set; the conservative default is the registry's; the invocation outcomes
//! are the contract value `mcp.call_outcome`; and a pack's empty reasons are
//! the contract value `mcp.discovery_empty_reason`.

mod contract_values;

use contract_values::{keys_of, list, set, values, variant_name};
use hv_contracts::ident::{CONTENT_MAX_BYTES, Generation, ID_MAX_BYTES, Id, OperationId};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::capability::{
    CancellationPolicy, CapabilityError, DescriptorRef, DiscoveryEmptyReason, EffectClass,
    Idempotency, Invocation, InvocationOutcome, OutputContract, PackState, Poll,
    ReconciliationMethod, ResourceFootprint, ToolDescriptor, VisibilityClass,
};
use hv_contracts::ports::identity::NativeSessionId;
use hv_contracts::ports::policy::Layer;
use hv_contracts::ports::work::{ApprovalDecisionWord, ApprovalRef, AttemptSpec, WorkScope};
use hv_contracts::tools::effect::{ExecutionContext, IsolationMechanism};
use hv_contracts::tools::footprint::RequestFootprint;
use hv_contracts::tools::result::{
    ArtifactRef, ArtifactState, ElicitationField, McpCallOutcome, McpElicitationRequest,
    StructuredResult,
};

fn read_tool() -> ToolDescriptor {
    ToolDescriptor {
        name: "read".to_owned(),
        version: 3,
        description: "Read a file.".to_owned(),
        pack: "core".to_owned(),
        visibility_class: VisibilityClass::Core,
        effect_class: EffectClass::PureRead,
        resource_footprint: ResourceFootprint {
            reads_workspace: true,
            parallel: true,
            ..ResourceFootprint::default()
        },
        idempotency: Idempotency::Idempotent,
        cancellation_policy: CancellationPolicy::Cooperative,
        required_capability: Some("fs.read".to_owned()),
        output_contract: OutputContract {
            max_bytes: 65_536,
            ladder: true,
        },
        reconciliation_method: ReconciliationMethod::None,
        exact_reuse_key_fields: vec!["path".to_owned()],
        input_schema: None,
        source_layer: None,
        max_concurrent: None,
    }
}

fn raw_artifact() -> ArtifactRef {
    ArtifactRef {
        id: "art-1".to_owned(),
        bytes: 812,
        digest: format!("sha256:{}", "ab".repeat(32)),
        state: ArtifactState::Committed,
        media_type: "application/octet-stream".to_owned(),
    }
}

/// A read carrying the same attempt context that Work receives.
fn invocation() -> Invocation {
    Invocation {
        operation_id: OperationId::new("018f6b1e-7c3a-7d4e-9f00-0000000000aa").unwrap(),
        scope: WorkScope {
            principal: "owner".to_owned(),
            session: NativeSessionId::parse("rk_01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap(),
        },
        generation: Generation(7),
        thread: Id::new("t-1").unwrap(),
        turn: Id::new("turn-1").unwrap(),
        descriptor: read_tool().reference(),
        call_id: "call-1".to_owned(),
        arguments: r#"{"path":"a"}"#.to_owned(),
        cwd: None,
        footprint: Some(RequestFootprint {
            reads: vec!["a".to_owned()],
            ..RequestFootprint::default()
        }),
        arguments_digest: None,
        context: Some(ExecutionContext {
            workspace_root: "/workspace".to_owned(),
            isolation: IsolationMechanism::None,
        }),
        approval: None,
        inline_output_max_bytes: None,
    }
}

/// The same admitted call through Work instead of the capability port.
fn attempt(invocation: &Invocation) -> AttemptSpec {
    AttemptSpec {
        operation_id: invocation.operation_id.clone(),
        scope: invocation.scope.clone(),
        generation: invocation.generation,
        thread: invocation.thread.clone(),
        turn: invocation.turn.clone(),
        call_id: invocation.call_id.clone(),
        tool: invocation.descriptor.name.clone(),
        command: invocation.arguments.clone(),
        cwd: invocation.cwd.clone(),
        descriptor: Some(invocation.descriptor.clone()),
        payload: None,
        footprint: invocation.footprint.clone(),
        arguments_digest: invocation.arguments_digest.clone(),
        context: invocation.context.clone(),
        env_refs: Vec::new(),
        credential_refs: Vec::new(),
        effect_digest: None,
        approval: invocation.approval.clone(),
        policy_revision: None,
        inline_output_max_bytes: invocation.inline_output_max_bytes,
    }
}

#[test]
fn invocation_work_context_round_trips() {
    let invocation = invocation();
    let value = serde_json::to_value(&invocation).unwrap();
    assert_eq!(
        value["scope"],
        serde_json::json!({
            "principal": "owner",
            "session": "rk_01ARZ3NDEKTSV4RRFFQ69G5FAV"
        })
    );
    assert_eq!(value["generation"], 7);
    assert_eq!(value["thread"], "t-1");
    assert_eq!(value["turn"], "turn-1");
    assert_eq!(
        value["context"],
        serde_json::json!({"workspace_root": "/workspace", "isolation": "none"})
    );
    assert_eq!(
        serde_json::from_value::<Invocation>(value).unwrap(),
        invocation
    );
}

#[test]
fn invocation_requires_each_work_identity_member() {
    let value = serde_json::to_value(invocation()).unwrap();
    for member in ["scope", "generation", "thread", "turn"] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(member).unwrap();
        let error = serde_json::from_value::<Invocation>(missing).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("missing field `{member}`")),
            "{member}: {error}"
        );
    }
}

#[test]
fn invocation_defaults_its_optional_context() {
    let mut expected = invocation();
    expected.context = None;
    let value = serde_json::to_value(&expected).unwrap();
    assert_eq!(value.get("context"), None);
    assert_eq!(
        serde_json::from_value::<Invocation>(value).unwrap(),
        expected
    );
    let journal = serde_json::to_string(&expected).unwrap();
    assert_eq!(
        serde_json::from_str::<Invocation>(&journal).unwrap(),
        expected
    );
}

#[test]
fn attempt_defaults_its_optional_context() {
    let mut expected = attempt(&invocation());
    expected.context = None;
    let value = serde_json::to_value(&expected).unwrap();
    assert_eq!(value.get("context"), None);
    assert_eq!(
        serde_json::from_value::<AttemptSpec>(value).unwrap(),
        expected
    );
    let journal = serde_json::to_string(&expected).unwrap();
    assert_eq!(
        serde_json::from_str::<AttemptSpec>(&journal).unwrap(),
        expected
    );
}

#[test]
fn both_ports_refuse_explicit_null_context() {
    let invocation = invocation();
    let mut work = serde_json::to_value(attempt(&invocation)).unwrap();
    let mut read = serde_json::to_value(invocation).unwrap();
    // Sabotage the present context without changing any other member.
    work["context"] = serde_json::Value::Null;
    read["context"] = serde_json::Value::Null;
    for error in [
        serde_json::from_value::<AttemptSpec>(work).unwrap_err(),
        serde_json::from_value::<Invocation>(read).unwrap_err(),
    ] {
        assert!(error.to_string().contains("invalid type: null"), "{error}");
    }
}

#[test]
fn both_ports_bound_their_thread_and_turn_ids() {
    let mut invocation = invocation();
    // Include punctuation admitted by the token alphabet.
    let token = "thread:turn/._-";
    let max = token.repeat(ID_MAX_BYTES.div_ceil(token.len()));
    let max = &max[..ID_MAX_BYTES];
    invocation.thread = Id::new(max).unwrap();
    invocation.turn = Id::new(max).unwrap();
    let attempt = attempt(&invocation);
    let read = serde_json::to_value(&invocation).unwrap();
    let work = serde_json::to_value(&attempt).unwrap();
    assert_eq!(read["thread"], max);
    assert_eq!(read["turn"], max);
    assert_eq!(
        serde_json::from_value::<Invocation>(read.clone()).unwrap(),
        invocation
    );
    assert_eq!(
        serde_json::from_value::<AttemptSpec>(work.clone()).unwrap(),
        attempt
    );
    // Each sabotage changes just one identity member of a legal document.
    for member in ["thread", "turn"] {
        for invalid in ["x".repeat(ID_MAX_BYTES + 1), String::new(), " \t".into()] {
            let mut read = read.clone();
            let mut work = work.clone();
            read[member] = serde_json::Value::String(invalid.clone());
            work[member] = serde_json::Value::String(invalid.clone());
            for error in [
                serde_json::from_value::<Invocation>(read).unwrap_err(),
                serde_json::from_value::<AttemptSpec>(work).unwrap_err(),
            ] {
                let message = error.to_string();
                assert!(message.contains("bound:"), "{member}: {error}");
                if invalid.len() > ID_MAX_BYTES {
                    assert!(
                        message.contains(&format!("exceed the {ID_MAX_BYTES}-byte bound")),
                        "{member}: {error}"
                    );
                }
            }
        }
    }
}

#[cfg(feature = "conv-rocket-app")]
#[test]
fn port_ids_admit_the_protocols_rendered_ids_at_the_bound() {
    use hv_contracts::conversation::rocket_app::{ThreadId, TurnId};

    let max = "t".repeat(ID_MAX_BYTES);
    let thread = ThreadId::new(&max).unwrap();
    let turn = TurnId::new(&max).unwrap();
    assert_eq!(Id::new(&thread.to_string()).unwrap(), thread.0);
    assert_eq!(Id::new(&turn.to_string()).unwrap(), turn.0);
}

#[test]
fn invocation_context_members_match_attempt_spec() {
    let invocation = invocation();
    let attempt = attempt(&invocation);
    // A08 parity covers the bounded Rust types as well as their wire text.
    let _: (&Id, &Id) = (&invocation.thread, &invocation.turn);
    let _: (&Id, &Id) = (&attempt.thread, &attempt.turn);
    let invocation = serde_json::to_value(&invocation).unwrap();
    let attempt = serde_json::to_value(&attempt).unwrap();
    let members = ["scope", "generation", "thread", "turn", "context"];
    let context_members = |value: &serde_json::Value| {
        members
            .iter()
            .map(|member| value.get(*member).cloned())
            .collect::<Option<Vec<_>>>()
    };
    let expected = context_members(&attempt).expect("every AttemptSpec context member");
    assert_eq!(context_members(&invocation), Some(expected.clone()));

    // Sabotage legs: renaming any mirrored wire member loses parity.
    for member in members {
        let mut renamed = invocation.clone();
        let object = renamed.as_object_mut().unwrap();
        let value = object.remove(member).unwrap();
        object.insert("renamed".to_owned(), value);
        assert_ne!(
            context_members(&renamed),
            Some(expected.clone()),
            "{member}"
        );
        assert!(
            serde_json::from_value::<Invocation>(renamed).is_err(),
            "{member}"
        );
    }
}

#[test]
fn conservative_descriptor_is_the_registry_default() {
    let tool = ToolDescriptor::conservative("mystery", "An MCP tool without a descriptor.");
    let default = &values()["tool_descriptor_fields"]["conservative_default"];
    assert_eq!(default["effect_class"], "unknown");
    assert_eq!(default["idempotency"], "non_idempotent");
    assert_eq!(default["exact_reuse"], "none");
    assert_eq!(default["parallel"], false);

    assert_eq!(variant_name(&tool.effect_class), "unknown");
    assert_eq!(variant_name(&tool.idempotency), "non_idempotent");
    assert_eq!(tool.effect_class, EffectClass::Unknown);
    assert_eq!(tool.idempotency, Idempotency::NonIdempotent);
    assert!(tool.exact_reuse_key_fields.is_empty());
    assert!(!tool.resource_footprint.parallel);
    assert_eq!(tool.version, 0);
    assert!(tool.pack.is_empty());
    assert!(!tool.is_pure_read());
    assert_eq!(
        tool.output_contract,
        OutputContract {
            max_bytes: CONTENT_MAX_BYTES as u64,
            ladder: false,
        }
    );
    assert_eq!(
        tool.reference(),
        DescriptorRef {
            name: "mystery".to_owned(),
            version: 0,
        }
    );
}

#[test]
fn descriptor_field_names_are_the_contract_value() {
    let mut expected = set(&list("tool_descriptor_fields", "values"));
    for identity in ["name", "version", "description"] {
        expected.insert(identity.to_owned());
    }
    assert_eq!(keys_of(&read_tool()), expected);
    assert_eq!(keys_of(&ToolDescriptor::conservative("x", "y")), expected);

    // The SPEC-TOOLS members appear only when set, and then by these names.
    let connector = ToolDescriptor {
        input_schema: Some(r#"{"type":"object"}"#.to_owned()),
        source_layer: Some(Layer::Repository),
        max_concurrent: Some(4),
        ..read_tool()
    };
    for added in ["input_schema", "source_layer", "max_concurrent"] {
        expected.insert(added.to_owned());
    }
    assert_eq!(keys_of(&connector), expected);
    let json = serde_json::to_value(&connector).unwrap();
    assert_eq!(json["source_layer"], "repository");
    assert_eq!(
        serde_json::from_value::<ToolDescriptor>(json).unwrap(),
        connector
    );
}

#[test]
fn only_a_pure_read_without_writes_network_or_terminal_skips_work() {
    assert!(read_tool().is_pure_read());
    for footprint in [
        ResourceFootprint {
            writes_workspace: true,
            ..ResourceFootprint::default()
        },
        ResourceFootprint {
            network: true,
            ..ResourceFootprint::default()
        },
        ResourceFootprint {
            pty: true,
            ..ResourceFootprint::default()
        },
    ] {
        let tool = ToolDescriptor {
            resource_footprint: footprint,
            ..read_tool()
        };
        assert!(!tool.is_pure_read(), "{footprint:?}");
    }
    for effect in [
        EffectClass::Workspace,
        EffectClass::External,
        EffectClass::Unknown,
    ] {
        let tool = ToolDescriptor {
            effect_class: effect,
            ..read_tool()
        };
        assert!(!tool.is_pure_read(), "{effect:?}");
    }
}

#[test]
fn the_tool_spec_is_the_model_facing_shape() {
    let tool = read_tool();
    let spec = tool.to_tool_spec().unwrap();
    assert_eq!(spec.name.as_str(), "read");
    assert_eq!(spec.description.as_str(), "Read a file.");
    assert_eq!(spec.input_schema, None);
    let schema = r#"{"type":"object","properties":{}}"#;
    let with_schema = ToolDescriptor {
        input_schema: Some(schema.to_owned()),
        ..read_tool()
    };
    assert_eq!(
        with_schema.to_tool_spec().unwrap().input_schema.as_deref(),
        Some(schema)
    );
}

#[test]
fn invocation_outcomes_are_the_mcp_call_outcomes() {
    let outcomes = [
        InvocationOutcome::Result {
            output: "fn main".to_owned(),
            truncated: false,
            duration_ms: 3,
            structured: Some(StructuredResult::Mcp {
                outcome: McpCallOutcome::Result,
            }),
            artifact: None,
        },
        InvocationOutcome::ToolError {
            message: "no such file".to_owned(),
        },
        InvocationOutcome::SchemaFailure {
            message: "missing field".to_owned(),
        },
        InvocationOutcome::ToolErrorMalformed {
            raw: raw_artifact(),
        },
        InvocationOutcome::Unknown,
    ];
    let names: Vec<String> = outcomes.iter().map(variant_name).collect();
    let expected = list("mcp.call_outcome", "values");
    assert_eq!(names, expected);
    let words: Vec<&str> = McpCallOutcome::ALL.iter().map(|word| word.wire()).collect();
    assert_eq!(words, expected);
    for outcome in outcomes {
        let json = serde_json::to_string(&outcome).unwrap();
        assert_eq!(
            serde_json::from_str::<InvocationOutcome>(&json).unwrap(),
            outcome
        );
    }
}

#[test]
fn descriptor_spellings_round_trip_and_unknown_fields_are_refused() {
    let tool = read_tool();
    let json = serde_json::to_value(&tool).unwrap();
    assert_eq!(json["visibility_class"], "core");
    assert_eq!(json["effect_class"], "pure_read");
    assert_eq!(json["cancellation_policy"], "cooperative");
    assert_eq!(json["reconciliation_method"], "none");
    assert_eq!(
        serde_json::from_value::<ToolDescriptor>(json.clone()).unwrap(),
        tool
    );
    let mut extra = json;
    extra["api_key"] = serde_json::Value::from("planted");
    assert!(serde_json::from_value::<ToolDescriptor>(extra).is_err());
    for spelling in ["preimage_postimage", "idempotency_key", "query"] {
        let method: ReconciliationMethod =
            serde_json::from_value(serde_json::Value::from(spelling)).unwrap();
        assert_eq!(variant_name(&method), spelling);
    }
}

#[test]
fn an_old_result_decodes_without_its_typed_head() {
    let old = r#"{"result":{"output":"fn main","truncated":false,"duration_ms":3}}"#;
    let outcome: InvocationOutcome = serde_json::from_str(old).unwrap();
    assert_eq!(
        outcome,
        InvocationOutcome::Result {
            output: "fn main".to_owned(),
            truncated: false,
            duration_ms: 3,
            structured: None,
            artifact: None,
        }
    );
}

#[test]
fn polls_and_pack_states_round_trip() {
    let polls = [
        Poll::Running,
        Poll::NeedsInput(McpElicitationRequest {
            server: "issues".to_owned(),
            message: "Which project?".to_owned(),
            fields: vec![ElicitationField {
                name: "project".to_owned(),
                label: "Project".to_owned(),
                required: true,
                secret: false,
            }],
        }),
        Poll::Done(InvocationOutcome::Unknown),
    ];
    for poll in polls {
        let json = serde_json::to_string(&poll).unwrap();
        assert_eq!(serde_json::from_str::<Poll>(&json).unwrap(), poll);
    }
    let reasons: Vec<&str> = DiscoveryEmptyReason::ALL
        .iter()
        .map(|reason| reason.wire())
        .collect();
    assert_eq!(reasons, list("mcp.discovery_empty_reason", "values"));
    for state in [
        PackState::Ready,
        PackState::Empty {
            reason: DiscoveryEmptyReason::PolicyBlocked,
        },
        PackState::Unavailable {
            reason: "server restarting".to_owned(),
        },
    ] {
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<PackState>(&json).unwrap(), state);
    }
    assert_eq!(
        serde_json::to_value(PackState::Empty {
            reason: DiscoveryEmptyReason::Connecting
        })
        .unwrap(),
        serde_json::json!({"empty": {"reason": "connecting"}})
    );
}

#[test]
fn errors_name_the_refusal() {
    let error = CapabilityError::NotPureRead {
        name: "shell".to_owned(),
    };
    assert_eq!(error.to_string(), "not a pure read: shell");
    assert_eq!(variant_name(&error), "not_pure_read");
}

#[test]
fn a_cancel_and_an_unknown_handle_are_their_own_words() {
    // A cancel is the port's own outcome beside the call outcomes, never a
    // tool error with a prefix.
    let cancelled = InvocationOutcome::Cancelled;
    assert_eq!(variant_name(&cancelled), "cancelled");
    assert!(!list("mcp.call_outcome", "values").contains(&"cancelled".to_owned()));
    let done = Poll::Done(cancelled);
    let json = serde_json::to_string(&done).unwrap();
    assert_eq!(json, r#"{"done":"cancelled"}"#);
    assert_eq!(serde_json::from_str::<Poll>(&json).unwrap(), done);
    // An unknown handle is not a refusal of a call.
    let unknown = CapabilityError::UnknownHandle {
        handle: "inv-9".to_owned(),
    };
    assert_eq!(variant_name(&unknown), "unknown_handle");
    assert_eq!(unknown.to_string(), "unknown invocation handle: inv-9");
    let json = serde_json::to_string(&unknown).unwrap();
    assert_eq!(
        serde_json::from_str::<CapabilityError>(&json).unwrap(),
        unknown
    );
}

#[test]
fn an_invocation_carries_its_admission_and_an_older_one_still_decodes() {
    // The required Work identity is present, but admission members written
    // before footprints still decode with none; an adapter refuses them.
    let old = serde_json::json!({
        "operation_id": "018f6b1e-7c3a-7d4e-9f00-0000000000aa",
        "scope": {"principal": "owner", "session": "rk_01ARZ3NDEKTSV4RRFFQ69G5FAV"},
        "generation": 7,
        "thread": "t-1",
        "turn": "turn-1",
        "descriptor": {"name": "read", "version": 1},
        "call_id": "call-1",
        "arguments": "{\"path\":\"a\"}",
        "cwd": null
    });
    let old: Invocation = serde_json::from_value(old).unwrap();
    assert_eq!(old.footprint, None);
    assert_eq!(old.arguments_digest, None);
    assert_eq!(old.approval, None);
    assert_eq!(old.context, None);

    // An approved read outside the workspace root carries its approval in
    // the shape an attempt carries it.
    let approved = Invocation {
        footprint: Some(RequestFootprint {
            reads: vec!["/etc/hosts".to_owned()],
            ..RequestFootprint::default()
        }),
        arguments_digest: Some(format!("sha256:{}", "ef".repeat(32))),
        approval: Some(ApprovalRef {
            request: "req-1".to_owned(),
            revision: 1,
            decision: ApprovalDecisionWord::AllowOnce,
            answered_via: Some("terminal".to_owned()),
            principal: Some("owner".to_owned()),
            approver: Some(PrincipalRef::new(PrincipalKind::Person, "owner", "org-1").unwrap()),
            effect_digest: None,
            policy_revision: Some(4),
            expires_at_unix_ms: Some(1_762_611_060_000),
        }),
        ..old
    };
    let value = serde_json::to_value(&approved).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert!(keys.contains(&"approval"), "{keys:?}");
    assert_eq!(value["approval"]["decision"], "allow_once");
    assert_eq!(
        serde_json::from_value::<Invocation>(value.clone()).unwrap(),
        approved
    );
    let mut planted = value;
    planted["credential"] = serde_json::Value::from("planted");
    assert!(serde_json::from_value::<Invocation>(planted).is_err());
}
