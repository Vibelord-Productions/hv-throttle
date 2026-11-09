//! The native descriptors: the engine's pack in the fixed pack order
//! (SPEC-TOOLS section 3.3; PRD RKT-TL-1, RKT-CE-5).
//!
//! Each descriptor carries the ten registry fields (contract value
//! `tool_descriptor_fields`), the model-facing schema from
//! [`super::schema::native_schema`] and a description from supplied texts.
//! The pack name, the bounds and every model-facing text are parameters
//! (PRD section 10.1): the composition root reads them from settings, and
//! a tool or a property without a text is refused rather than offered with
//! a literal.

use serde::{Deserialize, Serialize};

use crate::model::WireEnum;
use crate::ports::capability::{
    CancellationPolicy, EffectClass, Idempotency, OutputContract, ReconciliationMethod,
    ResourceFootprint, ToolDescriptor, VisibilityClass,
};
use crate::tools::native::{NativeBounds, NativeTool};
use crate::tools::schema::native_schema;

/// The capability an engine-internal tool names (SPEC-TOOLS section 3.3):
/// the engine serves it and never sends it to a port. A proposed contract
/// value, spelled as SPEC-TOOLS spells it.
pub const ENGINE_INTERNAL: &str = "engine/internal";

/// The revision of every native descriptor in this cut (SPEC-TOOLS section
/// 3.3): a change to a schema or a footprint bumps it, and a recheck
/// before dispatch compares it (decision A11).
pub const NATIVE_VERSION: u32 = 1;

/// The output bounds the descriptors state. Parameters from the
/// `tools.output.*` settings, never literals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescriptorBounds {
    /// The largest output of a tool other than the shell, in bytes.
    pub output_max_bytes: u64,
    /// The largest output of `shell` and `shell_poll`, in bytes.
    pub shell_output_max_bytes: u64,
}

/// The model-facing texts of the native tools: one per tool, from a
/// registry record (proposed as `tools.native.texts`), never a literal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTexts {
    /// One entry per tool.
    pub tools: Vec<ToolText>,
}

/// One tool's texts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolText {
    /// The tool.
    pub tool: NativeTool,
    /// What the tool does, for the model.
    pub description: String,
    /// What some of its arguments mean, for the model.
    #[serde(default)]
    pub properties: Vec<PropertyText>,
}

/// One argument's text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyText {
    /// The argument.
    pub name: String,
    /// What it means.
    pub description: String,
}

/// Why the native descriptors could not be built.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DescriptorError {
    /// A tool has no text.
    #[error("no text for the native tool {tool}")]
    MissingText {
        /// The tool.
        tool: NativeTool,
    },
    /// A tool has two texts.
    #[error("two texts for the native tool {tool}")]
    DuplicateText {
        /// The tool.
        tool: NativeTool,
    },
    /// A text describes an argument the tool does not have.
    #[error("the text of {tool} describes {property}, which it does not have")]
    UnknownProperty {
        /// The tool.
        tool: NativeTool,
        /// The argument named.
        property: String,
    },
}

/// The native descriptors of `pack`, in the pack order of
/// [`NativeTool::ALL`].
pub fn native_descriptors(
    pack: &str,
    bounds: &NativeBounds,
    output: &DescriptorBounds,
    texts: &NativeTexts,
) -> Result<Vec<ToolDescriptor>, DescriptorError> {
    NativeTool::ALL
        .iter()
        .map(|tool| native_descriptor(*tool, pack, bounds, output, texts))
        .collect()
}

/// The descriptor of one native tool.
pub fn native_descriptor(
    tool: NativeTool,
    pack: &str,
    bounds: &NativeBounds,
    output: &DescriptorBounds,
    texts: &NativeTexts,
) -> Result<ToolDescriptor, DescriptorError> {
    let mut matching = texts.tools.iter().filter(|text| text.tool == tool);
    let text = matching
        .next()
        .ok_or(DescriptorError::MissingText { tool })?;
    if matching.next().is_some() {
        return Err(DescriptorError::DuplicateText { tool });
    }
    let mut schema = native_schema(tool, bounds);
    for property in &text.properties {
        if !schema.describe(&property.name, &property.description) {
            return Err(DescriptorError::UnknownProperty {
                tool,
                property: property.name.clone(),
            });
        }
    }
    let shape = shape(tool);
    Ok(ToolDescriptor {
        name: tool.wire().to_owned(),
        version: NATIVE_VERSION,
        description: text.description.clone(),
        pack: pack.to_owned(),
        visibility_class: VisibilityClass::Core,
        effect_class: shape.effect,
        resource_footprint: shape.footprint,
        idempotency: shape.idempotency,
        cancellation_policy: shape.cancellation,
        required_capability: tool
            .is_engine_internal()
            .then(|| ENGINE_INTERNAL.to_owned()),
        output_contract: OutputContract {
            max_bytes: if shape.shell_output {
                output.shell_output_max_bytes
            } else {
                output.output_max_bytes
            },
            ladder: shape.ladder,
        },
        reconciliation_method: shape.reconciliation,
        exact_reuse_key_fields: shape
            .reuse
            .iter()
            .map(|field| (*field).to_owned())
            .collect(),
        input_schema: Some(schema.to_json_string()),
        source_layer: None,
        max_concurrent: None,
    })
}

/// The fixed part of one native descriptor.
struct Shape {
    effect: EffectClass,
    footprint: ResourceFootprint,
    idempotency: Idempotency,
    cancellation: CancellationPolicy,
    reconciliation: ReconciliationMethod,
    reuse: &'static [&'static str],
    ladder: bool,
    shell_output: bool,
}

/// Touches nothing.
const NOTHING: ResourceFootprint = ResourceFootprint {
    reads_workspace: false,
    writes_workspace: false,
    network: false,
    pty: false,
    parallel: false,
};

/// The table of SPEC-TOOLS section 3.3, with `context_edit` and
/// `memory_write` added (cross-check O8): both change something outside
/// the workspace files (the model context, a memory store), so policy asks
/// before either.
fn shape(tool: NativeTool) -> Shape {
    use CancellationPolicy::{Cooperative, Kill, NotCancellable};
    use EffectClass::{External, PureRead, Workspace};
    use Idempotency::{Idempotent, NonIdempotent};
    use ReconciliationMethod::{IdempotencyKey, PreimagePostimage, Query};

    let reads_parallel = ResourceFootprint {
        reads_workspace: true,
        parallel: true,
        ..NOTHING
    };
    let reads_writes = ResourceFootprint {
        reads_workspace: true,
        writes_workspace: true,
        ..NOTHING
    };
    let writes = ResourceFootprint {
        writes_workspace: true,
        ..NOTHING
    };
    let shell = ResourceFootprint {
        reads_workspace: true,
        writes_workspace: true,
        network: true,
        pty: true,
        parallel: false,
    };
    let pty = ResourceFootprint {
        pty: true,
        ..NOTHING
    };
    let network = ResourceFootprint {
        network: true,
        ..NOTHING
    };
    let parallel = ResourceFootprint {
        parallel: true,
        ..NOTHING
    };
    let none = ReconciliationMethod::None;
    let base = |effect, footprint, idempotency, cancellation, reconciliation| Shape {
        effect,
        footprint,
        idempotency,
        cancellation,
        reconciliation,
        reuse: &[],
        ladder: false,
        shell_output: false,
    };
    match tool {
        NativeTool::Read => Shape {
            reuse: &["path", "offset", "limit"],
            ladder: true,
            ..base(PureRead, reads_parallel, Idempotent, Cooperative, Query)
        },
        NativeTool::Ls => Shape {
            reuse: &["path", "depth"],
            ladder: true,
            ..base(PureRead, reads_parallel, Idempotent, Cooperative, Query)
        },
        NativeTool::Glob => Shape {
            reuse: &["pattern", "path"],
            ladder: true,
            ..base(PureRead, reads_parallel, Idempotent, Cooperative, Query)
        },
        NativeTool::Grep => Shape {
            reuse: &["pattern", "path", "glob", "case_insensitive", "context"],
            ladder: true,
            ..base(PureRead, reads_parallel, Idempotent, Cooperative, Query)
        },
        NativeTool::Edit => base(
            Workspace,
            reads_writes,
            NonIdempotent,
            Cooperative,
            PreimagePostimage,
        ),
        NativeTool::Write => base(
            Workspace,
            writes,
            Idempotent,
            Cooperative,
            PreimagePostimage,
        ),
        NativeTool::ApplyPatch => base(
            Workspace,
            reads_writes,
            NonIdempotent,
            Cooperative,
            PreimagePostimage,
        ),
        NativeTool::Shell => Shape {
            ladder: true,
            shell_output: true,
            ..base(External, shell, NonIdempotent, Kill, none)
        },
        NativeTool::ShellPoll => Shape {
            ladder: true,
            shell_output: true,
            ..base(PureRead, pty, Idempotent, Cooperative, Query)
        },
        NativeTool::ShellInput => base(External, pty, NonIdempotent, NotCancellable, none),
        NativeTool::ShellStop => base(External, pty, Idempotent, Kill, Query),
        NativeTool::WebFetch => Shape {
            reuse: &["url"],
            ladder: true,
            ..base(PureRead, network, Idempotent, Cooperative, Query)
        },
        NativeTool::AskUser => base(PureRead, NOTHING, NonIdempotent, Cooperative, none),
        NativeTool::Todo => base(PureRead, NOTHING, Idempotent, Cooperative, none),
        NativeTool::ContextEdit => base(External, NOTHING, Idempotent, Cooperative, Query),
        NativeTool::MemoryWrite => base(External, writes, Idempotent, Cooperative, IdempotencyKey),
        NativeTool::SpawnAgent => base(External, NOTHING, NonIdempotent, Cooperative, Query),
        NativeTool::SendMessage => base(External, NOTHING, NonIdempotent, NotCancellable, none),
        NativeTool::WaitAgent => base(PureRead, parallel, Idempotent, Cooperative, Query),
        NativeTool::InterruptAgent => base(External, NOTHING, Idempotent, Cooperative, Query),
        NativeTool::ListAgents => Shape {
            ladder: true,
            ..base(PureRead, parallel, Idempotent, Cooperative, Query)
        },
    }
}
