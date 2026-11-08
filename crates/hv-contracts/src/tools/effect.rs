//! The resolved effect: the object a person approves and the effect owner
//! verifies again at dispatch (`docs/architecture/verified-workspace-changes.md`,
//! "Exact review and execution binding"; hypervibe #135).
//!
//! Before an approval is requested, a tool intent resolves into a
//! [`ResolvedEffect`]: the tool, its exact arguments (for a shell call, the
//! exact script bytes in the command), the working directory, the declared
//! execution context, the environment and credential references and the
//! footprint. The trusted renderer derives the displayed action from it; the
//! model's summary is explanation only. Its [`ResolvedEffect::effect_digest`]
//! is the second canonical digest beside the arguments digest
//! ([`crate::tools::native::ToolArguments::digest`]): an approval binds it,
//! the attempt carries it, and the executor recomputes it before it runs
//! anything ([`crate::ports::work::AttemptSpec::verified_payload`]). Any
//! change to the target, the working directory, the script or the context
//! changes the digest, so it needs a fresh resolution and a fresh decision.
//!
//! No member holds a secret value or a hash of one: the secrets a call
//! needs cross as typed references ([`SecretRef`]) to records under
//! Throttle's custody. The executor obtains a lease for them from Throttle
//! at dispatch; the effect, the attempt and the receipt name the references
//! and never the value.

use serde::{Deserialize, Serialize};

use crate::ports::work::AttemptPayload;
use crate::tools::footprint::RequestFootprint;
use crate::tools::native::text_digest;
use crate::tools::secret::SecretRef;

/// Where and how a call runs, as the effect declares it. The executor
/// refuses an attempt whose declared context is not the one it runs in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionContext {
    /// The workspace root the call runs under, canonical and absolute.
    pub workspace_root: String,
    /// The isolation mechanism, as the executor's receipt names it. Wave 1
    /// runs with no OS boundary, and the word is then `none`; the surface
    /// says "no sandbox".
    pub isolation: String,
}

/// One tool intent, resolved into the effect a decision covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedEffect {
    /// The tool, as its descriptor names it.
    pub tool: String,
    /// The exact arguments, in their canonical typed form for a native
    /// tool and as given for an MCP or an opaque call.
    pub payload: AttemptPayload,
    /// The working directory, when the call names one.
    pub cwd: Option<String>,
    /// The declared execution context.
    pub context: ExecutionContext,
    /// The secrets the call's process receives in its environment, as
    /// typed references, never values. Throttle delivers each one to that
    /// process under a lease at dispatch.
    pub env_refs: Vec<SecretRef>,
    /// The credentials the call uses otherwise (a connector's account, a
    /// file descriptor), as typed references, never a secret value or a
    /// hash of one.
    pub credential_refs: Vec<SecretRef>,
    /// What the call touches.
    pub footprint: RequestFootprint,
}

impl ResolvedEffect {
    /// The canonical form the effect digest covers: the compact JSON of the
    /// effect, members in declaration order, the payload in its canonical
    /// form (the one [`AttemptPayload::arguments_digest`] reads) and absent
    /// options as `null`. It does not depend on the member order or the
    /// spacing of any text it was decoded from.
    pub fn canonical_json(&self) -> String {
        serde_json::to_string(self).expect("a resolved effect serializes")
    }

    /// The effect digest, `sha256:<hex>` over
    /// [`ResolvedEffect::canonical_json`]: the second canonical digest,
    /// computed one way by the engine before it asks and by the executor
    /// before it runs.
    pub fn effect_digest(&self) -> String {
        text_digest(&self.canonical_json())
    }
}
