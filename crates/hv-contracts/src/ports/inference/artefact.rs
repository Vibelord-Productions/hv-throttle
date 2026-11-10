//! Provider artefacts on the inference port (L11 wave 1, the inference
//! boundary's contract).
//!
//! A provider artefact is opaque state a provider produced and must receive
//! back byte for byte: a thinking signature, a redacted thinking block, an
//! encrypted reasoning item, a thought signature, `reasoning_content` or
//! `reasoning_details`, or a compaction item. Each binds to a model family, a
//! prompt prefix or an account, so the journal keeps it sealed beside its
//! neutral item with its provenance, and only Throttle decides, per artefact,
//! whether to replay it (the outcome's [`super::ReplayDisposition`] list).
//!
//! The port carries no provider bytes. [`ProviderArtefact::payload`] is a
//! reference into Throttle's custody, issued in the `block_ref` style: the
//! custody record holds the provider's wire bytes and the provenance. An
//! artefact attaches in three places, because providers attach them in three
//! places: a [`super::Part::Reasoning`] (Anthropic thinking, OpenAI
//! encrypted reasoning), a [`super::Part::ToolUse`] (Gemini's thought
//! signature rides on the function call), and an assistant
//! [`super::PromptMessage`] as a whole (DeepSeek and Kimi
//! `reasoning_content`, OpenRouter `reasoning_details`). Each attachment is
//! additive: a document without one decodes unchanged and re-encodes byte for
//! byte.

use serde::{Deserialize, Serialize};

use super::CatalogRevision;
use crate::account_identity::AccountRef;
use crate::ident::{BoundError, Digest, Name, Opaque};
use crate::model::{ModelRef, wire_enum};

wire_enum! {
    /// The kind of a [`ProviderArtefact`]: a closed set covering every
    /// provider Throttle supports (L11, widened to every supported provider
    /// in wave 1), spelled `<wire family>.<artefact>` exactly as the
    /// proposal ("The changes land in five crates", hv-contracts) lists
    /// them. A new kind is a contract change; an unknown spelling is
    /// refused.
    pub enum ArtefactKind {
        /// An Anthropic thinking block's signature (Messages API; also the
        /// Anthropic-wire pools Kimi Code, Muse Code and Z.ai).
        AnthropicThinkingSignature = "anthropic.thinking_signature",
        /// An Anthropic redacted thinking block.
        AnthropicRedactedThinking = "anthropic.redacted_thinking",
        /// An Anthropic compaction block.
        AnthropicCompaction = "anthropic.compaction",
        /// An OpenAI Responses reasoning item's `encrypted_content`.
        OpenaiEncryptedReasoning = "openai.encrypted_reasoning",
        /// An OpenAI Responses compaction item.
        OpenaiCompaction = "openai.compaction",
        /// A Gemini `thoughtSignature`, on a function call or a part.
        GeminiThoughtSignature = "gemini.thought_signature",
        /// `reasoning_content` on an OpenAI-compatible Chat assistant message
        /// (DeepSeek, Kimi and the other compatible routes).
        OpenaiCompatReasoningContent = "openai_compat.reasoning_content",
        /// OpenRouter's `reasoning_details` on an assistant message.
        OpenrouterReasoningDetails = "openrouter.reasoning_details",
    }
}

wire_enum! {
    /// The provider wire an artefact was produced on: one value per wire
    /// Throttle's adapters speak, which wave 2's renderers implement (the
    /// lock's widening: Anthropic Messages, OpenAI Responses, OpenAI-
    /// compatible Chat, and Gemini).
    pub enum ProviderApi {
        /// Anthropic Messages, and the pools that speak it.
        AnthropicMessages = "anthropic.messages",
        /// OpenAI Responses, stateless.
        OpenaiResponses = "openai.responses",
        /// OpenAI-compatible Chat Completions, OpenAI's own included.
        OpenaiCompatChat = "openai_compat.chat",
        /// Gemini `generateContent`.
        GeminiGenerateContent = "gemini.generate_content",
    }
}

/// Where a [`ProviderArtefact`] came from: what Throttle's replay decision
/// keys on (L11; the proposal's `ArtefactProvenance`). Every member is
/// required.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtefactProvenance {
    /// The provider that produced it, as Throttle names the provider (the
    /// same token alphabet as [`ModelRef`]'s members).
    pub provider: Name,
    /// The wire it was produced on.
    pub api: ProviderApi,
    /// The model the provider served the producing call with.
    pub served_model: ModelRef,
    /// The account that produced it: an opaque Throttle-minted keyed digest,
    /// never an account name or key (L11 ruling Q2, [`AccountRef`]).
    pub account_ref: AccountRef,
    /// The digest of the rendered prompt prefix the artefact was produced
    /// after, so a later request whose prefix differs is detected
    /// (`DroppedPrefixChanged`).
    pub prefix_digest: Digest,
    /// The catalogue revision the producing call was served under: the
    /// journaled catalogue identity (L11 ruling Q7).
    pub catalog_revision: CatalogRevision,
    /// When Throttle received it, milliseconds since the Unix epoch on
    /// Throttle's clock.
    pub produced_at_unix_ms: u64,
}

/// One provider artefact, by reference (L11 wave 1). The port carries no
/// provider bytes: `payload` is Throttle's custody reference, and the
/// custody record holds the provider's wire bytes with `provenance`.
///
/// ```
/// use hv_contracts::ports::inference::{ArtefactKind, ProviderArtefact};
///
/// let json = r#"{"kind":"gemini.thought_signature","payload":"art_01","provenance":{"provider":"gemini","api":"gemini.generate_content","served_model":{"pool":"gemini","model":"gemini-pro","effort":null},"account_ref":"acct-7c1e","prefix_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","catalog_revision":7,"produced_at_unix_ms":1762560000000}}"#;
/// let artefact: ProviderArtefact = serde_json::from_str(json).unwrap();
/// assert_eq!(artefact.kind, ArtefactKind::GeminiThoughtSignature);
/// assert_eq!(serde_json::to_string(&artefact).unwrap(), json);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderArtefact {
    /// What it is.
    pub kind: ArtefactKind,
    /// Throttle's custody reference to the bytes: stable, bounded and
    /// opaque to the engine, which journals it instead of the bytes.
    pub payload: Opaque,
    /// Where it came from.
    pub provenance: ArtefactProvenance,
}

/// Why a message-level artefact cannot be attached to a
/// [`super::PromptMessage`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MessageArtefactError {
    /// Only an assistant message carries a message-level artefact.
    #[error("a message-level provider artefact rides only on an assistant message")]
    NotAssistant,
    /// The message's parts and the artefact together pass
    /// [`super::PROMPT_MESSAGE_ENCODED_MAX`].
    #[error(transparent)]
    Bound(#[from] BoundError),
}
