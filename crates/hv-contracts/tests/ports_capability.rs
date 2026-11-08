//! Spec B section 1.2 test 7 and SPEC-TOOLS PR-T1: the tool descriptor and
//! the capability port's values. The descriptor's field names are the
//! contract value `tool_descriptor_fields` plus the identity fields (PRD
//! RKT-TL-1, RKT-CF-4), with the three SPEC-TOOLS members written only when
//! set; the conservative default is the registry's; the invocation outcomes
//! are the contract value `mcp.call_outcome`; and a pack's empty reasons are
//! the contract value `mcp.discovery_empty_reason`.

mod contract_values;

use contract_values::{keys_of, list, set, values, variant_name};
use hv_contracts::ident::CONTENT_MAX_BYTES;
use hv_contracts::model::WireEnum;
use hv_contracts::ports::capability::{
    CancellationPolicy, CapabilityError, DescriptorRef, DiscoveryEmptyReason, EffectClass,
    Idempotency, InvocationOutcome, OutputContract, PackState, Poll, ReconciliationMethod,
    ResourceFootprint, ToolDescriptor, VisibilityClass,
};
use hv_contracts::ports::policy::Layer;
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
    let spec = tool.to_tool_spec();
    assert_eq!(spec.name, "read");
    assert_eq!(spec.description, "Read a file.");
    assert_eq!(spec.input_schema, None);
    let schema = r#"{"type":"object","properties":{}}"#;
    let with_schema = ToolDescriptor {
        input_schema: Some(schema.to_owned()),
        ..read_tool()
    };
    assert_eq!(
        with_schema.to_tool_spec().input_schema.as_deref(),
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
