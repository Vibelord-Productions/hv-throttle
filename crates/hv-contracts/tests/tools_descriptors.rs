//! SPEC-TOOLS section 10.2, `tools_descriptors.rs`: the native descriptors
//! (section 3.3; PRD RKT-TL-1, RKT-CE-5; cross-check O8).
//!
//! The pack is in the fixed order; each descriptor matches the section 3.3
//! table, written out here independently; only the reads without writes,
//! network or terminal may skip Work; engine-internal tools name the
//! internal capability; every descriptor is revision 1 and carries its
//! schema and its supplied text; the payload mapping covers every tool that
//! reaches a port, pure reads included, and no engine-internal tool.

mod native_fixture;

use hv_contracts::model::WireEnum;
use hv_contracts::ports::capability::{
    CancellationPolicy, EffectClass, Idempotency, ReconciliationMethod, ResourceFootprint,
    VisibilityClass,
};
use hv_contracts::ports::work::AttemptPayload;
use hv_contracts::tools::descriptors::{
    DescriptorError, ENGINE_INTERNAL, NATIVE_VERSION, PropertyText, native_descriptors,
};
use hv_contracts::tools::native::{NativeTool, ToolArguments};
use hv_contracts::tools::schema::native_schema;
use native_fixture::{PACK, bounds, examples, output, texts};

/// One row of the SPEC-TOOLS section 3.3 table, plus `context_edit` and
/// `memory_write` (cross-check O8).
struct Row {
    tool: &'static str,
    effect: EffectClass,
    /// reads, writes, network, pty, parallel
    footprint: [bool; 5],
    idempotency: Idempotency,
    cancellation: CancellationPolicy,
    reconciliation: ReconciliationMethod,
    reuse: &'static [&'static str],
    ladder: bool,
}

fn table() -> Vec<Row> {
    use CancellationPolicy::{Cooperative, Kill, NotCancellable};
    use EffectClass::{External, PureRead, Workspace};
    use Idempotency::{Idempotent, NonIdempotent};
    use ReconciliationMethod::{IdempotencyKey, PreimagePostimage, Query};
    let none = ReconciliationMethod::None;
    let row = |tool: &'static str,
               effect: EffectClass,
               footprint: [bool; 5],
               idempotency: Idempotency,
               cancellation: CancellationPolicy,
               reconciliation: ReconciliationMethod,
               reuse: &'static [&'static str],
               ladder: bool| Row {
        tool,
        effect,
        footprint,
        idempotency,
        cancellation,
        reconciliation,
        reuse,
        ladder,
    };
    let reads = [true, false, false, false, true];
    let reads_writes = [true, true, false, false, false];
    let writes = [false, true, false, false, false];
    let pty = [false, false, false, true, false];
    let parallel = [false, false, false, false, true];
    let nothing = [false; 5];
    vec![
        row(
            "read",
            PureRead,
            reads,
            Idempotent,
            Cooperative,
            Query,
            &["path", "offset", "limit"],
            true,
        ),
        row(
            "ls",
            PureRead,
            reads,
            Idempotent,
            Cooperative,
            Query,
            &["path", "depth"],
            true,
        ),
        row(
            "glob",
            PureRead,
            reads,
            Idempotent,
            Cooperative,
            Query,
            &["pattern", "path"],
            true,
        ),
        row(
            "grep",
            PureRead,
            reads,
            Idempotent,
            Cooperative,
            Query,
            &["pattern", "path", "glob", "case_insensitive", "context"],
            true,
        ),
        row(
            "edit",
            Workspace,
            reads_writes,
            NonIdempotent,
            Cooperative,
            PreimagePostimage,
            &[],
            false,
        ),
        row(
            "write",
            Workspace,
            writes,
            Idempotent,
            Cooperative,
            PreimagePostimage,
            &[],
            false,
        ),
        row(
            "apply_patch",
            Workspace,
            reads_writes,
            NonIdempotent,
            Cooperative,
            PreimagePostimage,
            &[],
            false,
        ),
        row(
            "shell",
            External,
            [true, true, true, true, false],
            NonIdempotent,
            Kill,
            none,
            &[],
            true,
        ),
        row(
            "shell_poll",
            PureRead,
            pty,
            Idempotent,
            Cooperative,
            Query,
            &[],
            true,
        ),
        row(
            "shell_input",
            External,
            pty,
            NonIdempotent,
            NotCancellable,
            none,
            &[],
            false,
        ),
        row(
            "shell_stop",
            External,
            pty,
            Idempotent,
            Kill,
            Query,
            &[],
            false,
        ),
        row(
            "web_fetch",
            PureRead,
            [false, false, true, false, false],
            Idempotent,
            Cooperative,
            Query,
            &["url"],
            true,
        ),
        row(
            "ask_user",
            PureRead,
            nothing,
            NonIdempotent,
            Cooperative,
            none,
            &[],
            false,
        ),
        row(
            "todo",
            PureRead,
            nothing,
            Idempotent,
            Cooperative,
            none,
            &[],
            false,
        ),
        row(
            "context_edit",
            External,
            nothing,
            Idempotent,
            Cooperative,
            Query,
            &[],
            false,
        ),
        row(
            "memory_write",
            External,
            writes,
            Idempotent,
            Cooperative,
            IdempotencyKey,
            &[],
            false,
        ),
        row(
            "spawn_agent",
            External,
            nothing,
            NonIdempotent,
            Cooperative,
            Query,
            &[],
            false,
        ),
        row(
            "send_message",
            External,
            nothing,
            NonIdempotent,
            NotCancellable,
            none,
            &[],
            false,
        ),
        row(
            "wait_agent",
            PureRead,
            parallel,
            Idempotent,
            Cooperative,
            Query,
            &[],
            false,
        ),
        row(
            "interrupt_agent",
            External,
            nothing,
            Idempotent,
            Cooperative,
            Query,
            &[],
            false,
        ),
        row(
            "list_agents",
            PureRead,
            parallel,
            Idempotent,
            Cooperative,
            Query,
            &[],
            true,
        ),
    ]
}

#[test]
fn the_pack_is_the_fixed_order_and_matches_the_table() {
    let descriptors = native_descriptors(PACK, &bounds(), &output(), &texts()).unwrap();
    let names: Vec<&str> = descriptors.iter().map(|d| d.name.as_str()).collect();
    let wires: Vec<&str> = NativeTool::ALL.iter().map(|tool| tool.wire()).collect();
    assert_eq!(names, wires);
    let table = table();
    assert_eq!(table.len(), descriptors.len());
    for (row, descriptor) in table.iter().zip(&descriptors) {
        assert_eq!(descriptor.name, row.tool);
        let [reads, writes, network, pty, parallel] = row.footprint;
        assert_eq!(
            descriptor.resource_footprint,
            ResourceFootprint {
                reads_workspace: reads,
                writes_workspace: writes,
                network,
                pty,
                parallel,
            },
            "{}",
            row.tool
        );
        assert_eq!(descriptor.effect_class, row.effect, "{}", row.tool);
        assert_eq!(descriptor.idempotency, row.idempotency, "{}", row.tool);
        assert_eq!(
            descriptor.cancellation_policy, row.cancellation,
            "{}",
            row.tool
        );
        assert_eq!(
            descriptor.reconciliation_method, row.reconciliation,
            "{}",
            row.tool
        );
        assert_eq!(descriptor.exact_reuse_key_fields, row.reuse, "{}", row.tool);
        assert_eq!(
            descriptor.output_contract.ladder, row.ladder,
            "{}",
            row.tool
        );
        assert_eq!(descriptor.version, NATIVE_VERSION);
        assert_eq!(descriptor.version, 1);
        assert_eq!(descriptor.pack, PACK);
        assert_eq!(descriptor.visibility_class, VisibilityClass::Core);
        assert_eq!(descriptor.source_layer, None);
        assert_eq!(descriptor.max_concurrent, None);
    }
}

#[test]
fn only_reads_without_writes_network_or_terminal_skip_work() {
    let descriptors = native_descriptors(PACK, &bounds(), &output(), &texts()).unwrap();
    let pure: Vec<&str> = descriptors
        .iter()
        .filter(|d| d.is_pure_read())
        .map(|d| d.name.as_str())
        .collect();
    assert_eq!(
        pure,
        [
            "read",
            "ls",
            "glob",
            "grep",
            "ask_user",
            "todo",
            "wait_agent",
            "list_agents"
        ]
    );
    for live in ["shell_poll", "web_fetch"] {
        let descriptor = descriptors.iter().find(|d| d.name == live).unwrap();
        assert_eq!(descriptor.effect_class, EffectClass::PureRead);
        assert!(!descriptor.is_pure_read(), "{live} goes through Work");
    }
}

#[test]
fn engine_internal_tools_name_the_internal_capability() {
    let descriptors = native_descriptors(PACK, &bounds(), &output(), &texts()).unwrap();
    for (tool, descriptor) in NativeTool::ALL.iter().zip(&descriptors) {
        let expected = tool
            .is_engine_internal()
            .then(|| ENGINE_INTERNAL.to_owned());
        assert_eq!(descriptor.required_capability, expected, "{tool}");
    }
    assert_eq!(ENGINE_INTERNAL, "engine/internal");
}

#[test]
fn output_bounds_and_texts_are_the_supplied_ones() {
    let descriptors = native_descriptors(PACK, &bounds(), &output(), &texts()).unwrap();
    for descriptor in &descriptors {
        let expected = if ["shell", "shell_poll"].contains(&descriptor.name.as_str()) {
            output().shell_output_max_bytes
        } else {
            output().output_max_bytes
        };
        assert_eq!(
            descriptor.output_contract.max_bytes, expected,
            "{}",
            descriptor.name
        );
        assert_eq!(
            descriptor.description,
            format!("Fixture text for {}.", descriptor.name)
        );
        let spec = descriptor.to_tool_spec().unwrap();
        assert_eq!(
            spec.input_schema.as_deref(),
            descriptor.input_schema.as_deref()
        );
    }
}

#[test]
fn each_descriptor_carries_its_schema_with_the_supplied_member_texts() {
    let mut texts = texts();
    texts.tools[0].properties.push(PropertyText {
        name: "path".to_owned(),
        description: "The file to read.".to_owned(),
    });
    let descriptors = native_descriptors(PACK, &bounds(), &output(), &texts).unwrap();
    for (tool, descriptor) in NativeTool::ALL.iter().zip(&descriptors) {
        let mut expected = native_schema(*tool, &bounds());
        if *tool == NativeTool::Read {
            assert!(expected.describe("path", "The file to read."));
        }
        assert_eq!(
            descriptor.input_schema.as_deref(),
            Some(expected.to_json_string().as_str()),
            "{tool}"
        );
    }
}

#[test]
fn a_missing_duplicate_or_misdirected_text_is_refused() {
    let mut missing = texts();
    missing.tools.retain(|text| text.tool != NativeTool::Grep);
    assert_eq!(
        native_descriptors(PACK, &bounds(), &output(), &missing),
        Err(DescriptorError::MissingText {
            tool: NativeTool::Grep
        })
    );
    let mut twice = texts();
    let again = twice.tools[3].clone();
    twice.tools.push(again);
    assert_eq!(
        native_descriptors(PACK, &bounds(), &output(), &twice),
        Err(DescriptorError::DuplicateText {
            tool: NativeTool::Grep
        })
    );
    let mut stray = texts();
    stray.tools[0].properties.push(PropertyText {
        name: "api_key".to_owned(),
        description: "planted".to_owned(),
    });
    assert_eq!(
        native_descriptors(PACK, &bounds(), &output(), &stray),
        Err(DescriptorError::UnknownProperty {
            tool: NativeTool::Read,
            property: "api_key".to_owned()
        })
    );
}

#[test]
fn the_payload_mapping_covers_exactly_the_calls_that_go_to_work() {
    // Every tool that reaches a port has a payload, pure reads included, so
    // one executor behind Work serves reads and effects (cross-check section
    // 5); the nine engine-internal tools have none.
    let descriptors = native_descriptors(PACK, &bounds(), &output(), &texts()).unwrap();
    let examples = examples();
    let covered: Vec<NativeTool> = examples.iter().map(|(tool, _)| *tool).collect();
    assert_eq!(covered, NativeTool::ALL, "one example per native tool");
    let mut internal = Vec::new();
    let mut pure_reads = Vec::new();
    for (tool, text) in examples {
        let arguments = ToolArguments::decode(tool, text, &bounds()).unwrap();
        let descriptor = descriptors.iter().find(|d| d.name == tool.wire()).unwrap();
        let payload = AttemptPayload::from_arguments(&arguments);
        assert_eq!(payload.is_some(), !tool.is_engine_internal(), "{tool}");
        match payload {
            // The one canonical arguments digest: the payload's is the typed
            // arguments' for every native tool.
            Some(payload) => assert_eq!(payload.arguments_digest(), arguments.digest(), "{tool}"),
            None => internal.push(tool.wire()),
        }
        // The pure reads that reach a port: they go through Work too.
        if descriptor.is_pure_read() && !tool.is_engine_internal() {
            pure_reads.push(tool.wire());
        }
    }
    assert_eq!(
        internal,
        [
            "ask_user",
            "todo",
            "context_edit",
            "memory_write",
            "spawn_agent",
            "send_message",
            "wait_agent",
            "interrupt_agent",
            "list_agents",
        ]
    );
    assert_eq!(pure_reads, ["read", "ls", "glob", "grep"]);
}
