//! Spec B section 1.2 test 7: the tool descriptor and the capability port's
//! values. The descriptor's field names are the contract value
//! `tool_descriptor_fields` plus the identity fields (PRD RKT-TL-1, RKT-CF-4),
//! the conservative default is the registry's, and the invocation outcomes
//! are the contract value `mcp.call_outcome` without `tool_error_malformed`.

mod contract_values;

use contract_values::{keys_of, list, set, values, variant_name};
use hv_contracts::ident::CONTENT_MAX_BYTES;
use hv_contracts::ports::capability::{
    CancellationPolicy, CapabilityError, DescriptorRef, EffectClass, Idempotency,
    InvocationOutcome, OutputContract, ReconciliationMethod, ResourceFootprint, ToolDescriptor,
    VisibilityClass,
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
}

#[test]
fn invocation_outcomes_are_the_mcp_call_outcomes() {
    let outcomes = [
        InvocationOutcome::Result {
            output: "fn main".to_owned(),
            truncated: false,
            duration_ms: 3,
        },
        InvocationOutcome::ToolError {
            message: "no such file".to_owned(),
        },
        InvocationOutcome::SchemaFailure {
            message: "missing field".to_owned(),
        },
        InvocationOutcome::Unknown,
    ];
    let names: Vec<String> = outcomes.iter().map(variant_name).collect();
    let mut expected = list("mcp.call_outcome", "values");
    expected.retain(|name| name != "tool_error_malformed");
    assert_eq!(names, expected);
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
fn errors_name_the_refusal() {
    let error = CapabilityError::NotPureRead {
        name: "shell".to_owned(),
    };
    assert_eq!(error.to_string(), "not a pure read: shell");
    assert_eq!(variant_name(&error), "not_pure_read");
}
