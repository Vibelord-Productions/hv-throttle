//! Facts extracted once; the owning shell retains all original request bytes.

use hv_contracts::ident::{Name, Opaque};
use hv_contracts::model::RequestClass;

use crate::admission::owner::core::ModelFamily;

/// A half-open byte range in the original body; boundaries enclose one complete JSON value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteSpan {
    /// First byte of the value, inclusive.
    pub start: usize,
    /// First byte after the value, exclusive; never less than `start`.
    pub end: usize,
}

/// Original-body edit locations; edits must preserve all bytes outside registered fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSpans {
    /// Model name and suffix location.
    pub model: Option<ByteSpan>,
    /// Anthropic output limit location.
    pub max_tokens: Option<ByteSpan>,
    /// Responses output limit location.
    pub max_output_tokens: Option<ByteSpan>,
    /// Speed value location; removal also handles its JSON member delimiters.
    pub speed: Option<ByteSpan>,
}

/// Cache lifetime intent only; it does not authorize a paid hold or report a cache hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheLifetime {
    /// The caller supplied no lifetime intent.
    Unspecified,
    /// The caller disabled cache use.
    Disabled,
    /// The five-minute cache lifetime.
    FiveMinutes,
    /// The one-hour cache lifetime.
    OneHour,
}

/// A resolved paid service-tier decision; absence must remain distinct from a chosen default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceTierDecision {
    /// No service tier was supplied.
    Unspecified,
    /// The registered tier may be forwarded.
    Forward(Name),
    /// The requested tier is not authorized; dispatch must not silently substitute it.
    Refused,
}

/// The router's lowercase SHA-256 hex digest; only that digest, never its input text.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub Opaque);

/// A custody-local affinity lookup identity; it never contains an original header or token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AffinityKey(pub u64);

/// Codex affinity references only; the shell resolves them without retaining content here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffinityKeys {
    /// Session affinity, when present.
    pub session: Option<AffinityKey>,
    /// Turn affinity, when present.
    pub turn: Option<AffinityKey>,
    /// Prompt-cache affinity, when present; never the prompt itself.
    pub prompt_cache: Option<AffinityKey>,
}

/// Structural classifier inputs; class and hints remain attribution, never scheduling priority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifierInputs {
    /// Existing request-class attribution.
    pub class: RequestClass,
    /// Whether the request contains tool declarations.
    pub has_tools: bool,
    /// Whether the request contains images.
    pub has_images: bool,
    /// Whether the request contains prior tool results.
    pub has_tool_results: bool,
}

/// One parse's routing facts; no prompt, credential, raw header, or body is retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestFacts {
    /// Registered model name, without conversation content.
    pub model: Name,
    /// The model's routing family.
    pub family: ModelFamily,
    /// Whether the caller requested streaming.
    pub stream: bool,
    /// Anthropic output cap, if supplied.
    pub max_tokens: Option<u64>,
    /// Responses output cap, if supplied.
    pub max_output_tokens: Option<u64>,
    /// Registered speed choice, if supplied.
    pub speed: Option<Name>,
    /// Resolved Codex paid-tier decision.
    pub service_tier: ServiceTierDecision,
    /// Exact router digest, or absence when no identifying content exists.
    pub fingerprint: Option<Fingerprint>,
    /// Content-free references to Codex affinity identities.
    pub affinity: AffinityKeys,
    /// Cache lifetime used by later pricing and edit steps.
    pub cache_lifetime: CacheLifetime,
    /// Structural classifier inputs, not message text.
    pub classifier: ClassifierInputs,
    /// Original-body spans; native typed ingress may have no spans.
    pub spans: RequestSpans,
}
