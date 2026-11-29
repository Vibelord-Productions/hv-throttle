//! The inference port: one model call and its event stream (PRD RKT-TH-0,
//! RKT-TH-2; Rocket! plan section 4).
//!
//! Inference goes through Throttle only (operator ruling RKT-TH-0, settings
//! invariant `inference.throttle_only = true`). The port therefore names no
//! endpoint, key, account or URL: a request names a pool and a model
//! ([`ModelRef`]) and a request class, and only Throttle picks the account
//! and the route. The one implementation this port anticipates is the
//! Throttle adapter in `hv-inference`, which is not in this cut.
//!
//! A started call is an [`InferenceStream`] the engine pulls one event at a
//! time, so the engine stays sans-IO: it never waits on a socket.
//!
//! This module is also Rocket!'s side of the Throttle-facing contract (PRD
//! RKT-CE-1, RKT-CE-4, RKT-CE-7, RKT-CE-8; T1, T2, T3, T12): the unsigned
//! attribution members a request carries, the cache intent, the
//! no-substitution marker, and the served route, cache decision receipt,
//! attempt facts and settlement Throttle reports. The port carries intent
//! only. It names no TTL, breakpoint, cache key, cache beta to send,
//! endpoint, key or account: Throttle realizes all of them from its own
//! profile, and reports the betas it applied or stripped, which the engine
//! records and never acts on. It carries no provider window, paid overflow
//! budget or other subscription economics either: those stay in Lanes, and
//! the usage here is the run's owner telemetry.
//!
//! # Message parts and the one-text shortcut
//!
//! A [`PromptMessage`] is a role and one to [`PROMPT_PARTS_MAX`] [`Part`]s:
//! text, an opaque reasoning block by reference, a tool use, a tool result
//! or an inline attachment. Every value in a part is a bounded wire value
//! ([`crate::ident`]). An attachment travels inline ([`InlineBlob`]) because
//! the daemon cannot read the engine's store: its bytes are canonical padded
//! base64 on the wire, bounded before and after decoding, and checked
//! against its digest. An attachment never carries a credential.
//!
//! Request digests depend on bytes, so every message has exactly one
//! encoding. A message whose parts are exactly one text part is spelled
//! `{"role", "text"}`, the shape the port had before parts; every other
//! message is spelled `{"role", "parts"}`. Decoding refuses `parts` holding
//! exactly one text part, a message carrying both `text` and `parts`, a
//! message carrying neither, and a message with no parts.
//!
//! # Reasoning by reference
//!
//! Readable and summary reasoning arrive as
//! [`InferenceEvent::ReasoningDelta`] text. An opaque block (thinking with
//! its signature, redacted thinking, an encrypted reasoning item, a thought
//! signature) stays in Throttle's custody under T12: Throttle reports it as
//! [`InferenceEvent::OpaqueReasoning`] with a `block_ref` it issues, and the
//! engine journals the reference, never the bytes, so a fork or a rewind
//! copies references. A later request presents the block as a
//! [`Part::Reasoning`] with that reference. Throttle replays the bytes only
//! when the served model, the engine kind, the scope and the principal and
//! custody session ([`InferenceRequest::session`]) that produced the block
//! all match the request. A request with no custody session gets no
//! reference and has every reasoning part refused, so the default fails
//! closed. Anything else, including a reference presented from another
//! session or principal, is refused with
//! [`InferenceRefusal::ReasoningBlockUnavailable`], which never says whether
//! the block exists. A fork within one session tree keeps the session
//! attribution, so a fork replays.
//!
//! # Controls and their receipt
//!
//! [`RequestControls`] carries what the engine's registry keys set. Throttle
//! never fills in an unset control: it reaches the provider as absent, it is
//! listed as absent on Throttle's request record, and nothing is defaulted
//! silently. The outcome's [`ControlsReceipt`] says what Throttle did with
//! each control and each reasoning part. A control or a reasoning part the
//! receipt does not name reads as unknown, never as forwarded, and an
//! outcome without a receipt reads as all unknown.
//!
//! # The catalogue
//!
//! [`CatalogReadPort`] is the only catalogue read path: one method returns
//! the [`CatalogDocument`], Throttle's qualified catalogue at its
//! [`CatalogRevision`], with each model's [`ModelControls`]. It is not an
//! [`InferencePort`] method, and nothing else reads the catalogue. The engine
//! resolves a requested model and effort in the document before every model
//! call and holds no model list, effort ladder or alias table of its own
//! (PRD RKT-UC-15). It validates a request's controls against the document
//! it read, and the request names that document's revision.
//!
//! # Refusals
//!
//! A call that cannot start is an [`InferenceError`]. A call Throttle does
//! not admit for capacity is [`InferenceError::Capacity`]: an admission
//! refusal, answered with HTTP 503 and never 429, whose closed
//! [`CapacityCause`] says why and whose [`CapacityScope`] says whose limit
//! it was. `rocket exec` reports the causes `pool` and `concurrency` as
//! `pool_refused` (exit 75) and `budget`, of either scope, as
//! `budget_refused` (exit 77: a person must act). A spent budget is an
//! admission refusal, never a row of [`InferenceRefusal`] (coordinator
//! ruling, 9 November 2026).
//!
//! A request Throttle will not serve as asked is [`InferenceError::Refused`]
//! with a row of [`InferenceRefusal`], this port's closed refusal set, and
//! the control or part that caused it (`rocket exec` reports
//! `inference_refused`, the row in its detail). The same rows appear in a
//! receipt and in a reasoning disposition. They are not the attempt taxonomy
//! of [`crate::refusal`]; each row is registered in Throttle's refusal-site
//! registry when the daemon emits it.
//!
//! # Provider artefacts, replay and finality (L11 wave 1)
//!
//! A provider artefact ([`ProviderArtefact`]) is opaque provider state the
//! provider must receive back byte for byte. It crosses by reference, with
//! its [`ArtefactProvenance`], on a [`Part::Reasoning`], a
//! [`Part::ToolUse`] or an assistant [`PromptMessage`] as a whole. Throttle
//! alone decides, per artefact, whether to replay it, and reports each
//! decision as a [`ReplayDisposition`] on [`InferenceOutcome::replay`], so
//! the engine journals every drop. `ReasoningDisposition` no longer has a
//! `wrapped` row: nothing produced it, and the word is refused (L11 ruling
//! Q1, no schema-id bump).
//!
//! A streamed tool call's arguments are provisional until
//! [`InferenceEvent::ToolCall`], the final-arguments signal (L15).
//! [`InferenceEvent::ToolCallDelta`] carries provisional arguments for
//! display and never runs.
//!
//! [`CatalogModel`] carries the per-model capability record the engine
//! compiles against (L11, directive 2): replay rule, binding scope, cache
//! mechanism, thinking modes, tool choice under thinking, context window,
//! tariff, interleaved field, reasoning mode, tool style, strict schema and
//! parallel tools. In this contract each is optional; the catalogue data
//! that fails closed on a missing cell arrives with the catalogue.
//!
//! # Size
//!
//! A message holds at most [`PROMPT_PARTS_MAX`] parts whose encodings sum to
//! at most [`PROMPT_MESSAGE_ENCODED_MAX`], 32 MiB, the provider request
//! ceiling; [`PromptMessage::new`] and decoding refuse more. A request is one
//! transport frame of at most [`INFERENCE_REQUEST_MAX_BYTES`]. The other new documents
//! ([`RequestControls`], [`ControlsReceipt`], [`ModelControls`],
//! [`CatalogDocument`]) are bounded member by member, and
//! `tests/ports_inference.rs` encodes the largest legal one of each.
//! Independently legal messages and tools can exceed the aggregate transport
//! cap when combined; their member limits do not replace that cap.
//!
//! A request carries at most [`INFERENCE_MESSAGES_MAX`] messages and
//! [`INFERENCE_TOOLS_MAX`] tools. Tool names are [`Name`], descriptions are
//! [`Content`], and schemas are [`ToolInputSchema`]. Constructors and decoding
//! return a [`BoundError`] for invalid members; neither truncates a value.
//! Text and reasoning deltas carry [`Content`]; provisional call ids carry
//! [`Id`], and failure reasons carry [`Name`]. Producers use snake_case reasons.
//! The request frame cap still applies to the sum of all bounded members.
//!
//! An event is one line of at most [`INFERENCE_EVENT_LINE_MAX_BYTES`]. A
//! [`InferenceEvent::ToolCall`] is bounded member by member to fit it: its
//! call id, tool and summary are [`Id`], [`Name`] and [`Label`], and its
//! arguments are at most [`TOOL_CALL_ARGUMENTS_MAX_BYTES`] encoded, which
//! leaves [`TOOL_CALL_RESERVE_BYTES`] for the rest of the line.

use std::fmt;

use sha2::{Digest as _, Sha256};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeStruct, Serializer};
use serde::{Deserialize, Serialize};

use crate::ident::{
    BoundError, BoundedVec, Content, Digest, Id, LIST_MAX, Label, Name, Opaque, OperationId,
    PAGE_MAX_ITEMS, ShortText,
};
use crate::model::{Engine, ModelRef, ReasoningForm, RequestClass, wire_enum};
use crate::money::{ApiPriceRates, MicroDollars};
use crate::ports::work::CommissionId;

mod artefact;

pub use artefact::{
    ArtefactKind, ArtefactProvenance, MessageArtefactError, ProviderApi, ProviderArtefact,
};

/// The owner-socket usage read document and its journal sibling. The alias
/// keeps the port name stable while the receipt crate owns the shared record
/// definitions and their bounds.
pub use crate::run_receipt::{UsageJournalRead, UsageReadDocument as UsageRead};

/// Largest number of parts in one [`PromptMessage`]. A message is bounded by
/// its parts: [`LIST_MAX`], the lanes2 small-list bound, holds an assistant
/// message's reasoning blocks, text and parallel tool calls, or a user
/// message's tool results and attachments.
pub const PROMPT_PARTS_MAX: usize = LIST_MAX;
/// Largest attachment, in decoded bytes: 5 MiB, the structural ceiling of an
/// [`InlineBlob`]. The Rocket! key `throttle.client.attachment_max_bytes`
/// sets the enforced value, at or below it; a larger file needs a reference
/// the daemon can read, which wave 1 does not have.
pub const ATTACHMENT_MAX_BYTES: usize = 5 * 1024 * 1024;
/// Largest attachment on the wire: its canonical padded base64 text,
/// `4 * ceil(ATTACHMENT_MAX_BYTES / 3)` = 6,990,508 bytes. A longer text is
/// refused before it is decoded.
pub const ATTACHMENT_MAX_ENCODED_BYTES: usize = 4 * ATTACHMENT_MAX_BYTES.div_ceil(3);
/// Largest encoded [`Part`], in bytes: an attachment at
/// [`ATTACHMENT_MAX_ENCODED_BYTES`] plus 1,024 bytes for its tag, media type
/// and digest. Every other part is smaller: a content chunk with every byte
/// escaped is at most twice [`crate::ident::CONTENT_MAX_BYTES`] plus its
/// tag, ids and names.
pub const PROMPT_PART_MAX_BYTES: usize = ATTACHMENT_MAX_ENCODED_BYTES + 1024;
/// Largest sum of the encoded sizes of one message's parts, in bytes: 32 MiB,
/// the provider request ceiling. [`PromptMessage::new`] and decoding keep a
/// running sum and refuse a message past it, even when every part is within
/// [`PROMPT_PART_MAX_BYTES`]. A message-level [`ProviderArtefact`] counts in
/// the same sum ([`PromptMessage::with_artefact`] and decoding refuse a
/// message whose parts and artefact pass it), so the message bound below
/// holds with one.
pub const PROMPT_MESSAGE_ENCODED_MAX: usize = 32 * 1024 * 1024;
/// Largest encoded [`PromptMessage`], in bytes: its parts at
/// [`PROMPT_MESSAGE_ENCODED_MAX`], one separator per part, and 1,024 bytes
/// for the role, the provenance and the member names: 33,555,520 bytes.
pub const PROMPT_MESSAGE_MAX_BYTES: usize = PROMPT_MESSAGE_ENCODED_MAX + PROMPT_PARTS_MAX + 1024;
/// Largest encoded [`InferenceRequest`], in bytes: the transport bound of
/// PR 4, which both ends enforce on the one frame a request is. It holds one
/// message at [`PROMPT_MESSAGE_MAX_BYTES`] and 1 MiB for the request's other
/// members. With no tools and unset attribution/cache intent, the maximum
/// controls fixture fits the 1,032,192-byte conversation body bound:
/// 33,555,520 + 1,048,576 = 34,604,096 bytes. A conversation of several
/// messages shares it, as it shares the provider's 32 MiB request ceiling.
pub const INFERENCE_REQUEST_MAX_BYTES: usize = PROMPT_MESSAGE_MAX_BYTES + 1024 * 1024;
/// Largest line of the `hv.inference/1` event stream, in bytes, its newline
/// included: 1 MiB, the one-bus NDJSON codec's line cap. Both ends enforce
/// it. The daemon splits provider text and reasoning on character boundaries
/// at [`crate::ident::CONTENT_MAX_BYTES`] before constructing events. Even
/// escaped chunks fit this line cap: text needs at most 327,698 bytes and
/// reasoning at most 327,730, including the newline (the max-fill tests).
/// It ends the stream with a typed
/// [`InferenceEvent::Failed`] rather than write a longer line of any other
/// event; a client refuses a longer line as a framing error.
pub const INFERENCE_EVENT_LINE_MAX_BYTES: usize = 1024 * 1024;
/// A liveness line of the `hv.inference/1` event stream (VIBE-3629): a line
/// of exactly one LF byte. It is framing, not an [`InferenceEvent`]: it
/// carries nothing, is never counted in usage or cost and is never shown,
/// and a reader takes it only as a sign that the stream is alive (it resets
/// the idle deadline, never the first-event, first-content or whole-call
/// bound). The service writes one only for a provider's own ping on that
/// call's upstream stream, and only to a reader whose accept value asks for
/// it ([`accept_takes_liveness`]). Any other line that does not parse as an
/// event stays a framing error. This holds for this stream alone: the
/// one-bus NDJSON codec of A43 and its shared vectors are unchanged, and
/// every other road refuses an empty line.
pub const INFERENCE_LIVENESS_LINE: &[u8] = b"\n";

/// The `hv.inference/1` media type.
pub const INFERENCE_MEDIA_TYPE: &str = "application/vnd.hypervibe.inference.v1+json";

/// The accept media-type parameter by which an `hv.inference/1` reader says
/// it takes liveness lines (VIBE-3629, the coordinator's decision). It is a
/// parameter, not a member of [`InferenceRequest`]: a service of an earlier
/// build refuses an unknown request member, but its accepts check compares
/// only the media type before `;`, so it still serves the call as v1 and
/// writes no liveness line; an engine of an earlier build sends no
/// parameter, so a newer service writes none to it. The member's relay
/// forwards the accept value unchanged. It changes framing only: it never
/// selects a route, account, budget, model or digest, and a response never
/// echoes it.
pub const INFERENCE_LIVENESS_PARAMETER: &str = "liveness=lf";

/// The accept value a reader that takes liveness lines sends.
pub const INFERENCE_ACCEPT_WITH_LIVENESS: &str =
    "application/vnd.hypervibe.inference.v1+json; liveness=lf";

/// Whether `line`, a line of the `hv.inference/1` event stream with its
/// newline, is a liveness line: exactly [`INFERENCE_LIVENESS_LINE`], and
/// nothing else (not CR LF, not blanks, not an empty slice). The reader and
/// the writer both decide with this one function.
pub fn is_liveness_line(line: &[u8]) -> bool {
    line == INFERENCE_LIVENESS_LINE
}

/// Whether an accept value asks for liveness lines: one of its media ranges
/// is [`INFERENCE_MEDIA_TYPE`] (ASCII case ignored, as the accepts check
/// reads it) with a parameter exactly [`INFERENCE_LIVENESS_PARAMETER`] (blanks
/// around it ignored). Another value, an empty one, or the parameter on any
/// other media range asks for nothing. The service's stream writer decides
/// with this one function, in one place.
pub fn accept_takes_liveness(accept: &str) -> bool {
    accept.split(',').any(|range| {
        let mut parts = range.split(';');
        let media = parts.next().unwrap_or_default().trim();
        media.eq_ignore_ascii_case(INFERENCE_MEDIA_TYPE)
            && parts.any(|parameter| parameter.trim() == INFERENCE_LIVENESS_PARAMETER)
    })
}
/// Bytes of an [`InferenceEvent::ToolCall`] line kept for everything but
/// its arguments: 1,024. They hold the tag, the member names, the call id
/// (an [`Id`], at most [`crate::ident::ID_MAX_BYTES`]), the tool (a
/// [`Name`]), the summary (a [`Label`], at most twice
/// [`crate::ident::LABEL_MAX_BYTES`] once escaped), their quotes and the
/// newline. The largest of those takes 769 bytes, which
/// `tests/ports_inference.rs` measures.
pub const TOOL_CALL_RESERVE_BYTES: usize = 1024;
/// Largest encoded [`ToolCallArguments`], in bytes:
/// [`INFERENCE_EVENT_LINE_MAX_BYTES`] less [`TOOL_CALL_RESERVE_BYTES`],
/// 1,047,552 bytes. The encoded length is the length of the arguments' JSON
/// string as this crate writes it, quotes and escapes included, so a tool
/// call within every bound is one event line. Longer arguments are refused
/// when built and when decoded; a stream whose model writes them ends with
/// a terminal [`InferenceEvent::Failed`] instead (the exit reason
/// `tool_call_too_large`, PRD RKT-OD-38).
pub const TOOL_CALL_ARGUMENTS_MAX_BYTES: usize =
    INFERENCE_EVENT_LINE_MAX_BYTES - TOOL_CALL_RESERVE_BYTES;
/// Largest number of messages in one inference request.
pub const INFERENCE_MESSAGES_MAX: usize = 1024;
/// Largest number of tools in one inference request.
pub const INFERENCE_TOOLS_MAX: usize = 256;
/// Largest encoded tool input schema, including JSON string quotes and escapes.
pub const TOOL_INPUT_SCHEMA_MAX_BYTES: usize = TOOL_CALL_ARGUMENTS_MAX_BYTES;
/// Largest number of stop sequences in [`RequestControls::stop`].
pub const STOP_MAX: usize = 8;
/// Largest number of betas in [`RequestControls::betas`].
pub const BETAS_MAX: usize = 16;
/// Largest number of family options in a request or a catalogue entry.
pub const FAMILY_OPTIONS_MAX: usize = 16;
/// Largest number of choices one family option declares.
pub const FAMILY_OPTION_CHOICES_MAX: usize = 16;
/// Largest number of entries in each control list of a [`ControlsReceipt`]
/// and in [`ModelControls::supported`].
pub const CONTROLS_MAX: usize = 32;
/// Largest number of reasoning dispositions in one [`ControlsReceipt`].
pub const REASONING_DISPOSITIONS_MAX: usize = LIST_MAX;
/// Largest number of reasoning forms or effort levels in a [`ModelControls`].
pub const CATALOG_LEVELS_MAX: usize = 8;
/// Largest number of models in a [`CatalogDocument`]: [`PAGE_MAX_ITEMS`], the
/// lanes2 page bound.
pub const CATALOG_MODELS_MAX: usize = PAGE_MAX_ITEMS;
/// Largest number of cache lifetimes one [`CacheMechanism::ExplicitBreakpoints`]
/// declares.
pub const CACHE_TTLS_MAX: usize = 4;
/// Largest number of thinking modes in [`CatalogModel::thinking_modes`]: one
/// of each [`ThinkingMode`].
pub const THINKING_MODES_MAX: usize = 8;

/// One model call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceRequest {
    /// The call's operation id, stable across retries (harness model HC-3
    /// item 7).
    pub operation_id: OperationId,
    /// Why the call is made (contract value `request_class`, PRD RKT-CE-1).
    pub request_class: RequestClass,
    /// The pool, model and effort asked for. Throttle may serve another
    /// model; it reports the one it served.
    pub model: ModelRef,
    /// The conversation so far, oldest first.
    pub messages: BoundedVec<PromptMessage, INFERENCE_MESSAGES_MAX>,
    /// The tools the model may call.
    pub tools: BoundedVec<ToolSpec, INFERENCE_TOOLS_MAX>,
    /// T1's unsigned attribution members.
    #[serde(default)]
    pub attribution: Attribution,
    /// What the request's cacheable shape is (PRD RKT-CE-4). Every native
    /// `main` call carries one.
    #[serde(default)]
    pub cache_intent: Option<CacheIntent>,
    /// Whether Throttle may serve another model (T2, PRD RKT-UC-18).
    #[serde(default)]
    pub substitution: Substitution,
    /// The opaque scope token of the thread's last opaque reasoning (T12),
    /// so Throttle keeps affinity or answers `reasoning_scope_changed`.
    #[serde(default)]
    pub reasoning_scope: Option<String>,
    /// The caller's deadline, as the caller's time in milliseconds. Throttle
    /// may use it for placement; it is never a licence to retry.
    #[serde(default)]
    pub deadline_unix_ms: Option<u64>,
    /// The controls the engine's registry keys set. Throttle never fills in
    /// an unset one. A request without the member sets none.
    #[serde(default)]
    pub controls: RequestControls,
    /// The catalogue revision the engine validated `controls` against.
    /// Throttle refuses a request that sets a control and names a revision
    /// other than its current one with
    /// [`InferenceRefusal::ControlUnsupportedByModel`], and the engine reads
    /// the catalogue and validates again. A request that sets no control is
    /// not refused for its revision. A request without the member names
    /// revision 0.
    #[serde(default)]
    pub catalog_revision: CatalogRevision,
    /// The custody session of the call's opaque reasoning: hv-agent sets the
    /// native session id, and a thread forked inside the session keeps it.
    /// Throttle issues a `block_ref` and replays a [`Part::Reasoning`] only
    /// for the session that produced the block. `None` fails closed: Throttle
    /// issues no `block_ref` and refuses every reasoning part with
    /// [`InferenceRefusal::ReasoningBlockUnavailable`]. It is the session
    /// [`Attribution::session`] names; attribution grants nothing, custody
    /// keys the blocks. A request without the member has none.
    #[serde(default)]
    pub session: Option<Id>,
    /// The sealed commission's per-run ceiling. The commission id in
    /// [`Attribution::commission`] keys the daemon ledger across resumed
    /// attempts; a budget without that attribution is refused before dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_budget: Option<RunBudget>,
}

/// The per-commission inference ceiling carried on every dispatch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunBudget {
    /// Filled by the engine at a commissioned call (row 5b-9): `ceiling_micro_usd` from the budget sealed in Work (`TaskSpec.budget.inference_micro_usd`, S15, HV-02), and `unpriced` Refuse whenever a budget is sealed, so a route with no catalogue price is refused by name (`commission_budget_unpriced`); a commission sealed with no budget sends no `RunBudget`. Throttle enforces the sealed figure and defines no second budget; it never crosses rocket.app/1.
    /// The positive whole-micro-USD ceiling sealed for the commission.
    #[serde(deserialize_with = "deserialize_positive_micro_dollars")]
    pub ceiling_micro_usd: MicroDollars,
    /// Whether an unpriced route may proceed.
    #[serde(default)]
    pub unpriced: RunUnpriced,
}

wire_enum! {
    /// The policy for a route with no catalogue price.
    #[derive(Default)]
    pub enum RunUnpriced {
        /// Admit and report the call as unpriced or unchecked.
        #[default]
        Allow = "allow",
        /// Refuse before any upstream byte.
        Refuse = "refuse",
    }
}

/// The figures attached to a commission-budget capacity refusal.
///
/// A call of the commission counts in exactly one of `settled_micro_usd` (it
/// has a settled amount), `estimated_micro_usd` (no settled amount, a
/// list-price estimate) or `unpriced_calls` (neither). What counts against
/// the ceiling is `settled_micro_usd + estimated_micro_usd +
/// reserved_micro_usd`; the three are never added where a person reads them,
/// because an estimate is not a settled figure. While `unpriced_calls` is not
/// zero the three together are a lower bound of what the run cost.
///
/// Every member is required (VIBE-3167): an absent money figure would read
/// as zero to one reader and as unknown to another. A refusal whose figures
/// are not known carries no state at all. Decoding checks the state as a
/// whole ([`RawRunBudgetState`]): a state that says more unheld calls than
/// unpriced calls does not decode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawRunBudgetState")]
pub struct RunBudgetState {
    /// The sealed ceiling.
    pub ceiling_micro_usd: MicroDollars,
    /// The settled amounts of this commission and scope.
    pub settled_micro_usd: MicroDollars,
    /// The list-price estimates of calls with no settled amount: calls a
    /// provider bills and Throttle does not settle (a person's own API key,
    /// a paid call whose settlement is pending). Never a settled figure;
    /// zero when there is none.
    pub estimated_micro_usd: MicroDollars,
    /// Reservations still held for this commission: calls in flight, and
    /// calls that ended with no amount where an API key could serve them,
    /// each at the worst-case list price of its request. Held in memory: a
    /// daemon restart forgets them.
    pub reserved_micro_usd: MicroDollars,
    /// Calls whose price is not known.
    pub unpriced_calls: u64,
    /// The calls counted in `settled_micro_usd` and `estimated_micro_usd`:
    /// every call with a settled amount or an estimate.
    pub priced_calls: u64,
    /// Of `unpriced_calls`: calls an API key served that ended with no
    /// amount and whose reservation is not held now (reservations live in
    /// memory, and the daemon restarted since). Never more than
    /// `unpriced_calls`. The ceiling does not count them.
    pub unpriced_unheld_calls: u64,
}

/// The wire form of a [`RunBudgetState`], before its counts are checked
/// against each other: the same seven required members, and no other.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRunBudgetState {
    ceiling_micro_usd: MicroDollars,
    settled_micro_usd: MicroDollars,
    estimated_micro_usd: MicroDollars,
    reserved_micro_usd: MicroDollars,
    unpriced_calls: u64,
    priced_calls: u64,
    unpriced_unheld_calls: u64,
}

impl TryFrom<RawRunBudgetState> for RunBudgetState {
    type Error = &'static str;

    fn try_from(raw: RawRunBudgetState) -> Result<Self, Self::Error> {
        if raw.unpriced_unheld_calls > raw.unpriced_calls {
            return Err("unpriced_unheld_calls is a part of unpriced_calls and cannot exceed it");
        }
        Ok(Self {
            ceiling_micro_usd: raw.ceiling_micro_usd,
            settled_micro_usd: raw.settled_micro_usd,
            estimated_micro_usd: raw.estimated_micro_usd,
            reserved_micro_usd: raw.reserved_micro_usd,
            unpriced_calls: raw.unpriced_calls,
            priced_calls: raw.priced_calls,
            unpriced_unheld_calls: raw.unpriced_unheld_calls,
        })
    }
}

fn deserialize_positive_micro_dollars<'de, D>(deserializer: D) -> Result<MicroDollars, D::Error>
where
    D: Deserializer<'de>,
{
    let value = MicroDollars::deserialize(deserializer)?;
    if value.0 == 0 {
        return Err(de::Error::custom("ceiling_micro_usd must be positive"));
    }
    Ok(value)
}

/// T1's unsigned attribution members. They feed fairness keys, request logs
/// and usage facts, and they grant nothing. The authority members (the Lanes
/// grant, the runtime binding) are the adapter's and never cross this port.
///
/// ```
/// use hv_contracts::ports::inference::Attribution;
///
/// assert_eq!(Attribution::default().session, None);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribution {
    /// The native session id, as text.
    pub session: Option<String>,
    /// The agent incarnation making the call.
    pub agent: Option<String>,
    /// The agent that delegated to it.
    pub parent_agent: Option<String>,
    /// The workflow run, when a workflow makes the call.
    pub workflow_run: Option<String>,
    /// The workflow step.
    pub step: Option<String>,
    /// The engine's turn id, as text. Throttle echoes it for the join (PRD
    /// section 5B.6).
    pub turn_key: Option<String>,
    /// The commission the call runs under, when it runs under one (E1b's
    /// [`CommissionId`]; the coordinator's id ruling, BEY-7611). It only
    /// scopes the run receipt's read (R5): inference facts join Work's run
    /// attempts on [`InferenceRequest::operation_id`], which Throttle's
    /// [`InferenceOutcome::request_id`] refines, and the session and the
    /// turn key are display and grouping only there. A request never
    /// carries an attempt id. Additive: a request without the member runs
    /// under no commission, and `None` is not written, so a request outside
    /// a commission keeps its encoding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commission: Option<CommissionId>,
}

/// Whether Throttle may serve a model other than the one asked for (T2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Substitution {
    /// The no-substitution marker of PRD RKT-UC-18: Throttle refuses, typed
    /// and not retryable, rather than serve another model.
    #[default]
    None,
    /// Throttle may serve another model and reports the one it served.
    Permitted,
}

/// One message of a model call's conversation: a role and one to
/// [`PROMPT_PARTS_MAX`] parts.
///
/// A message of exactly one text part is spelled `{"role", "text",
/// "provenance"}`, and only that way; every other message is spelled
/// `{"role", "parts", "provenance"}` (see the module documentation). A
/// message without `provenance` is a person's, as before parts. Its parts'
/// encodings sum to at most [`PROMPT_MESSAGE_ENCODED_MAX`].
///
/// An assistant message may carry one message-level [`ProviderArtefact`]
/// (L11 wave 1: DeepSeek and Kimi `reasoning_content`, OpenRouter
/// `reasoning_details`), spelled as a last member `artefact` and only when
/// present. Decoding refuses it on any other role, refuses `"artefact":
/// null`, and counts its encoding in the message's encoded sum.
///
/// ```
/// use hv_contracts::ident::{BoundedVec, Content};
/// use hv_contracts::ports::inference::{PromptMessage, PromptRole, Provenance};
///
/// let text = Content::new("go").unwrap();
/// let message = PromptMessage::from_text(PromptRole::User, text, Provenance::Human);
/// let json = serde_json::to_string(&message).unwrap();
/// assert_eq!(json, r#"{"role":"user","text":"go","provenance":"human"}"#);
///
/// // One text part spelled as `parts` would be a second encoding: refused.
/// let long_form = r#"{"role":"user","parts":[{"text":{"text":"go"}}]}"#;
/// assert!(serde_json::from_str::<PromptMessage>(long_form).is_err());
///
/// // A message with no parts is refused when built and when decoded.
/// let none = PromptMessage::new(PromptRole::User, BoundedVec::empty(), Provenance::Human);
/// assert!(none.is_err());
/// assert!(serde_json::from_str::<PromptMessage>(r#"{"role":"user","parts":[]}"#).is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptMessage {
    /// Who wrote it.
    pub role: PromptRole,
    /// Its parts, never empty and within [`PROMPT_MESSAGE_ENCODED_MAX`]:
    /// private, so every message keeps both rules.
    parts: BoundedVec<Part, PROMPT_PARTS_MAX>,
    /// Where the text came from (PRD RKT-SF-4). The model sees untrusted
    /// text as data; provenance travels here, never in prose.
    pub provenance: Provenance,
    /// The message-level provider artefact, on an assistant message only:
    /// private, so the role rule and the encoded sum hold, and boxed, so a
    /// message without one stays small.
    artefact: Option<Box<ProviderArtefact>>,
}

impl PromptMessage {
    /// A message of `parts`. An empty list is refused ([`BoundError::Empty`]),
    /// and so are parts whose encodings sum past
    /// [`PROMPT_MESSAGE_ENCODED_MAX`] ([`BoundError::TooLong`]).
    pub fn new(
        role: PromptRole,
        parts: BoundedVec<Part, PROMPT_PARTS_MAX>,
        provenance: Provenance,
    ) -> Result<Self, BoundError> {
        if parts.is_empty() {
            return Err(BoundError::Empty);
        }
        let mut total = 0usize;
        for part in &parts {
            total = within_message_cap(total, part)?;
        }
        Ok(Self {
            role,
            parts,
            provenance,
            artefact: None,
        })
    }

    /// A message of one text part, which encodes as `{"role", "text",
    /// "provenance"}`.
    pub fn from_text(role: PromptRole, text: Content, provenance: Provenance) -> Self {
        let parts = BoundedVec::new(vec![Part::Text { text }])
            .expect("one part is within PROMPT_PARTS_MAX");
        Self {
            role,
            parts,
            provenance,
            artefact: None,
        }
    }

    /// A message of `text` exactly as it is, cut into text parts at the
    /// largest character boundary at or below [`crate::ident::CONTENT_MAX_BYTES`]
    /// from the start, so the split is deterministic and the parts
    /// concatenate to `text` byte for byte. Nothing is rewritten or dropped:
    /// empty text ([`BoundError::Empty`]), a character outside the text
    /// alphabet ([`BoundError::Alphabet`]) and text past
    /// [`PROMPT_PARTS_MAX`] parts ([`BoundError::TooMany`]) are refused.
    pub fn from_long_text(
        role: PromptRole,
        text: &str,
        provenance: Provenance,
    ) -> Result<Self, BoundError> {
        let mut parts = Vec::new();
        for chunk in text_chunks(text) {
            if parts.len() == PROMPT_PARTS_MAX {
                return Err(BoundError::TooMany {
                    max: PROMPT_PARTS_MAX,
                    len: PROMPT_PARTS_MAX + 1,
                });
            }
            parts.push(Part::Text {
                text: Content::new(chunk)?,
            });
        }
        Self::new(role, BoundedVec::new(parts)?, provenance)
    }

    /// The parts, in order.
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// The parts, unwrapped.
    pub fn into_parts(self) -> BoundedVec<Part, PROMPT_PARTS_MAX> {
        self.parts
    }

    /// The text of a message of exactly one text part, the shortcut form;
    /// `None` for every other message.
    pub fn text(&self) -> Option<&Content> {
        match self.parts.as_slice() {
            [Part::Text { text }] => Some(text),
            _ => None,
        }
    }

    /// The message-level provider artefact, when the message carries one.
    pub fn artefact(&self) -> Option<&ProviderArtefact> {
        self.artefact.as_deref()
    }

    /// This message with `artefact` as its message-level provider artefact
    /// (L11 wave 1). Refused on a role other than assistant
    /// ([`MessageArtefactError::NotAssistant`]) and when the parts and the
    /// artefact together pass [`PROMPT_MESSAGE_ENCODED_MAX`]
    /// ([`MessageArtefactError::Bound`]).
    pub fn with_artefact(
        mut self,
        artefact: ProviderArtefact,
    ) -> Result<Self, MessageArtefactError> {
        if self.role != PromptRole::Assistant {
            return Err(MessageArtefactError::NotAssistant);
        }
        let mut total = 0usize;
        for part in &self.parts {
            total = within_message_cap(total, part)?;
        }
        within_cap_with(total, encoded_len(&artefact))?;
        self.artefact = Some(Box::new(artefact));
        Ok(self)
    }
}

/// The chunks [`PromptMessage::from_long_text`] cuts `text` into: each the
/// longest prefix of the rest that ends on a character boundary at or below
/// [`crate::ident::CONTENT_MAX_BYTES`].
fn text_chunks(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut end = rest.len().min(crate::ident::CONTENT_MAX_BYTES);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (chunk, tail) = rest.split_at(end);
        rest = tail;
        Some(chunk)
    })
}

/// The encoded size of `value`, in bytes, counted without keeping the bytes.
fn encoded_len<T: Serialize>(value: &T) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, value) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

/// `total` plus the encoded size of `part`, or the refusal when the sum
/// passes [`PROMPT_MESSAGE_ENCODED_MAX`].
fn within_message_cap(total: usize, part: &Part) -> Result<usize, BoundError> {
    within_cap_with(total, encoded_len(part))
}

/// `total` plus `bytes`, or the refusal when the sum passes
/// [`PROMPT_MESSAGE_ENCODED_MAX`].
fn within_cap_with(total: usize, bytes: usize) -> Result<usize, BoundError> {
    let total = total.saturating_add(bytes);
    if total > PROMPT_MESSAGE_ENCODED_MAX {
        return Err(BoundError::TooLong {
            max: PROMPT_MESSAGE_ENCODED_MAX,
            len: total,
        });
    }
    Ok(total)
}

impl Serialize for PromptMessage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let members = if self.artefact.is_some() { 4 } else { 3 };
        let mut state = serializer.serialize_struct("PromptMessage", members)?;
        state.serialize_field("role", &self.role)?;
        match self.text() {
            Some(text) => state.serialize_field("text", text)?,
            None => state.serialize_field("parts", &self.parts)?,
        }
        state.serialize_field("provenance", &self.provenance)?;
        if let Some(artefact) = &self.artefact {
            state.serialize_field("artefact", artefact)?;
        }
        state.end()
    }
}

/// The members a [`PromptMessage`] may carry.
const PROMPT_MESSAGE_MEMBERS: &[&str] = &["role", "text", "parts", "provenance", "artefact"];

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum PromptMessageMember {
    Role,
    Text,
    Parts,
    Provenance,
    Artefact,
}

/// Decodes a message's parts with a running sum of their encoded sizes, so a
/// message past [`PROMPT_MESSAGE_ENCODED_MAX`] is refused at the part that
/// passes it.
struct PartsSeed;

impl<'de> DeserializeSeed<'de> for PartsSeed {
    type Value = BoundedVec<Part, PROMPT_PARTS_MAX>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for PartsSeed {
    type Value = BoundedVec<Part, PROMPT_PARTS_MAX>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "at most {PROMPT_PARTS_MAX} parts of at most {PROMPT_MESSAGE_ENCODED_MAX} encoded bytes"
        )
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut parts = Vec::new();
        let mut total = 0usize;
        while let Some(part) = seq.next_element::<Part>()? {
            if parts.len() == PROMPT_PARTS_MAX {
                return Err(de::Error::custom(BoundError::TooMany {
                    max: PROMPT_PARTS_MAX,
                    len: PROMPT_PARTS_MAX + 1,
                }));
            }
            total = within_message_cap(total, &part).map_err(de::Error::custom)?;
            parts.push(part);
        }
        BoundedVec::new(parts).map_err(de::Error::custom)
    }
}

struct PromptMessageVisitor;

impl<'de> Visitor<'de> for PromptMessageVisitor {
    type Value = PromptMessage;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "a prompt message: `role`, either `text` or `parts`, `provenance`, and an assistant's `artefact`",
        )
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<PromptMessage, A::Error> {
        let mut role: Option<PromptRole> = None;
        let mut text: Option<Content> = None;
        let mut parts: Option<BoundedVec<Part, PROMPT_PARTS_MAX>> = None;
        let mut provenance: Option<Provenance> = None;
        let mut artefact: Option<ProviderArtefact> = None;
        while let Some(member) = map.next_key::<PromptMessageMember>()? {
            match member {
                PromptMessageMember::Role => {
                    if role.is_some() {
                        return Err(de::Error::duplicate_field("role"));
                    }
                    role = Some(map.next_value()?);
                }
                PromptMessageMember::Text => {
                    if text.is_some() {
                        return Err(de::Error::duplicate_field("text"));
                    }
                    text = Some(map.next_value()?);
                }
                PromptMessageMember::Parts => {
                    if parts.is_some() {
                        return Err(de::Error::duplicate_field("parts"));
                    }
                    parts = Some(map.next_value_seed(PartsSeed)?);
                }
                PromptMessageMember::Provenance => {
                    if provenance.is_some() {
                        return Err(de::Error::duplicate_field("provenance"));
                    }
                    provenance = Some(map.next_value()?);
                }
                PromptMessageMember::Artefact => {
                    if artefact.is_some() {
                        return Err(de::Error::duplicate_field("artefact"));
                    }
                    // A present member holds an artefact: `null` is refused.
                    artefact = Some(map.next_value()?);
                }
            }
        }
        let role = role.ok_or_else(|| de::Error::missing_field("role"))?;
        // A message without the member is a person's, as before parts.
        let provenance = provenance.unwrap_or_default();
        let message = match (text, parts) {
            (Some(text), None) => PromptMessage::from_text(role, text, provenance),
            (None, Some(parts)) => {
                if parts.is_empty() {
                    return Err(de::Error::custom("a prompt message has no parts"));
                }
                if matches!(parts.as_slice(), [Part::Text { .. }]) {
                    return Err(de::Error::custom(
                        "a prompt message of one text part is spelled `{role, text}`",
                    ));
                }
                PromptMessage {
                    role,
                    parts,
                    provenance,
                    artefact: None,
                }
            }
            (Some(_), Some(_)) => {
                return Err(de::Error::custom(
                    "a prompt message carries both `text` and `parts`",
                ));
            }
            (None, None) => {
                return Err(de::Error::custom(
                    "a prompt message carries neither `text` nor `parts`",
                ));
            }
        };
        match artefact {
            None => Ok(message),
            Some(artefact) => message.with_artefact(artefact).map_err(de::Error::custom),
        }
    }
}

impl<'de> Deserialize<'de> for PromptMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_struct(
            "PromptMessage",
            PROMPT_MESSAGE_MEMBERS,
            PromptMessageVisitor,
        )
    }
}

/// Where a message's text came from: PRD RKT-SF-4's list, plus
/// `child_report` (PRD section 5B.7: a subagent's result is an untrusted
/// item) and `model` (the model's own words). Untrusted text is never
/// consent, and only `human` passes a gate that needs a person (RKT-SF-4:
/// budget and permission escalation, `/hypercode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    /// The person driving the thread.
    #[default]
    Human,
    /// A script.
    Script,
    /// A tool's output.
    Tool,
    /// A webhook.
    Webhook,
    /// A message from another lane (PRD RKT-LN-3).
    LaneMessage,
    /// A child agent's report.
    ChildReport,
    /// The model's own words: an assistant message that joins the
    /// conversation after a call. Never human, so the model cannot pass a
    /// gate that needs a person by writing the words a person would.
    Model,
}

/// What Rocket! tells Throttle about a request's cacheable shape (PRD
/// RKT-CE-4; tokenomics section 7; the cache contract's "Minimal additions").
/// The field names are the contract value `cache_intent_fields`, spelled
/// exactly as listed. Intent only: Throttle applies its T2 profile and
/// realizes any lifetime, block boundary or key. Nothing here selects a
/// profile, an account or a route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheIntent {
    /// The segments, in the order the body renders them. Parallel to
    /// `segment_revisions` and `stability_class`.
    pub segment_ids: Vec<String>,
    /// One revision per segment. A changed revision is the first change the
    /// cache contract asks Rocket! to explain.
    pub segment_revisions: Vec<u64>,
    /// Indices into `segment_ids` after which a provider block boundary may
    /// fall, ascending.
    pub block_boundaries: Vec<u32>,
    /// One stability class per segment.
    pub stability_class: Vec<StabilityClass>,
    /// How long the prefix is expected to be reused, from the setting
    /// `cache.intent.reuse_horizon.<class>`.
    pub reuse_horizon: ReuseHorizon,
    /// How many further calls are expected to reuse the prefix; `None` when
    /// unknown, never 0.
    pub remaining_reuse: Option<u32>,
    /// The cohort the prefix may be shared within. Never across tenants
    /// (settings invariant `cache.cross_tenant_reuse = false`).
    pub scope: CacheScope,
    /// The strictest retention the request allows, from the setting
    /// `cache.retention_ceiling`.
    pub retention_ceiling: RetentionCeiling,
    /// The caller's deadline, as the caller's time in milliseconds; the same
    /// value as [`InferenceRequest::deadline_unix_ms`] when set.
    pub deadline: Option<u64>,
    /// A T2 profile id the policy permits; `None` lets Throttle use any
    /// qualified profile.
    pub permitted_profile: Option<String>,
}

/// How stable a segment is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StabilityClass {
    /// The tool pack and invariant instructions.
    Frozen,
    /// The project scope.
    Stable,
    /// The session's history.
    Session,
    /// The turn's changing tail.
    Turn,
    /// Never cached (quotas, timestamps).
    Volatile,
}

/// How long a prefix is expected to be reused: the values of the setting
/// `cache.intent.reuse_horizon.<class>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReuseHorizon {
    /// Not reused.
    None,
    /// Within the turn.
    Turn,
    /// Within the task.
    Task,
    /// Within the session.
    Session,
}

/// The cohort a prefix may be shared within.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheScope {
    /// One session.
    Session,
    /// One workspace.
    Workspace,
    /// One principal.
    Principal,
}

/// The strictest retention a request allows: the values of the setting
/// `cache.retention_ceiling`. The registry names only the default,
/// `inherit_strictest`; the other values are this contract's proposal until
/// the registry owner confirms them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionCeiling {
    /// The strictest ceiling of every scope that applies.
    InheritStrictest,
    /// At most the session.
    Session,
    /// At most the task.
    Task,
    /// At most the turn.
    Turn,
    /// No retention.
    None,
}

/// Why a [`CacheIntent`] is malformed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CacheIntentError {
    /// The three per-segment lists differ in length.
    #[error("segment lists differ in length")]
    LengthMismatch,
    /// The block boundaries are not strictly ascending.
    #[error("block boundaries are not ascending")]
    BoundaryOrder,
    /// A block boundary names no segment.
    #[error("block boundary {0} names no segment")]
    BoundaryOutOfRange(u32),
    /// A volatile segment comes before a frozen or stable one (the cache
    /// contract's ordering rule, meaning 1).
    #[error("segment {0} is volatile and comes before a frozen or stable segment")]
    VolatileBeforeStable(usize),
}

impl CacheIntent {
    /// Check the intent's structure: the three per-segment lists have one
    /// length, the boundaries ascend and name segments, and no volatile
    /// segment comes before a frozen or stable one.
    pub fn check(&self) -> Result<(), CacheIntentError> {
        let segments = self.segment_ids.len();
        if self.segment_revisions.len() != segments || self.stability_class.len() != segments {
            return Err(CacheIntentError::LengthMismatch);
        }
        if self
            .block_boundaries
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(CacheIntentError::BoundaryOrder);
        }
        if let Some(boundary) = self.block_boundaries.iter().find(|boundary| {
            usize::try_from(**boundary)
                .ok()
                .is_none_or(|index| index >= segments)
        }) {
            return Err(CacheIntentError::BoundaryOutOfRange(*boundary));
        }
        let first_volatile = self
            .stability_class
            .iter()
            .position(|class| *class == StabilityClass::Volatile);
        if let Some(volatile) = first_volatile {
            let later_stable = self.stability_class[volatile..]
                .iter()
                .any(|class| matches!(class, StabilityClass::Frozen | StabilityClass::Stable));
            if later_stable {
                return Err(CacheIntentError::VolatileBeforeStable(volatile));
            }
        }
        Ok(())
    }
}

/// One part of a [`PromptMessage`]. No provider payload crosses the port:
/// reasoning and attachments travel by reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Part {
    /// Text.
    Text {
        /// The text.
        text: Content,
    },
    /// An opaque reasoning block, by reference. The block stays in
    /// Throttle's custody (T12); Throttle replays its bytes only for the
    /// same served model, engine kind, scope, principal and session
    /// attribution, and refuses anything else with
    /// [`InferenceRefusal::ReasoningBlockUnavailable`].
    Reasoning {
        /// The form the block was produced in.
        form: ReasoningForm,
        /// The model and engine that produced it: replay keys.
        origin: ReasoningOrigin,
        /// Throttle's reasoning scope token (T12) the block is valid in,
        /// when it gave one.
        #[serde(deserialize_with = "crate::ident::nullable")]
        scope: Option<Name>,
        /// Throttle's reference to the block, from
        /// [`InferenceEvent::OpaqueReasoning`].
        block_ref: Id,
        /// The block's size, in bytes, as Throttle reported it.
        bytes: u64,
        /// The provider artefact the block is, by reference with its
        /// provenance (L11 wave 1): Anthropic thinking and OpenAI encrypted
        /// reasoning. Additive: absent when there is none, never `null`.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ident::present"
        )]
        artefact: Option<ProviderArtefact>,
    },
    /// A tool call the model made.
    ToolUse {
        /// The model's call id.
        call_id: Id,
        /// The tool.
        tool: Name,
        /// The arguments, as the model gave them.
        arguments: Content,
        /// The provider artefact that rides on the call, by reference with
        /// its provenance (L11 wave 1): Gemini's thought signature on a
        /// function call. Additive: absent when there is none, never
        /// `null`.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ident::present"
        )]
        artefact: Option<ProviderArtefact>,
    },
    /// The result of a tool call.
    ToolResult {
        /// The call id the result answers.
        call_id: Id,
        /// The result. For a call the engine did not run (the person's
        /// denial, the engine's refusal), the product's fixed sentence for
        /// that decision, never text a tool or the model gave.
        content: Content,
        /// The result is an error (VIBE-3628): the call was denied by the
        /// person or refused by the engine. The engine sets it ONLY from its
        /// own decision record, never from a tool's output or anything the
        /// model sent, so a tool cannot mark its own result an error and a
        /// model cannot clear one. A renderer writes the provider's error
        /// mark from it. Additive: written only when set; an absent member
        /// reads as `false`, and an explicit `false` or `null` is refused
        /// (record word 4's absent-only rule).
        #[serde(
            default,
            deserialize_with = "crate::ident::only_true",
            skip_serializing_if = "std::ops::Not::not"
        )]
        is_error: bool,
    },
    /// An attachment, carried inline.
    Attachment(InlineBlob),
}

/// An attachment carried inline: its media type, its digest and its bytes.
///
/// On the wire `data` is canonical padded base64 (RFC 4648 section 4, the
/// standard alphabet), the one encoding: at most
/// [`ATTACHMENT_MAX_ENCODED_BYTES`] of text, refused before decoding when
/// longer, decoding to one to [`ATTACHMENT_MAX_BYTES`] bytes. Decoding
/// refuses any other spelling of the same bytes, and refuses a `digest` that
/// is not the SHA-256 of the decoded bytes. An attachment is an ordinary
/// payload and never carries a credential: a secret reaches a process only
/// by grant (A33).
///
/// ```
/// use hv_contracts::ident::Name;
/// use hv_contracts::ports::inference::{InlineBlob, InlineBytes};
///
/// let data = InlineBytes::new(b"png".to_vec()).unwrap();
/// let blob = InlineBlob::new(Name::new("image/png").unwrap(), data);
/// let json = serde_json::to_string(&blob).unwrap();
/// assert!(json.ends_with(r#""data":"cG5n"}"#));
/// assert_eq!(serde_json::from_str::<InlineBlob>(&json).unwrap(), blob);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "InlineBlobWire")]
pub struct InlineBlob {
    media_type: Name,
    digest: Digest,
    data: InlineBytes,
}

impl InlineBlob {
    /// An attachment of `data`, with the digest of `data`.
    pub fn new(media_type: Name, data: InlineBytes) -> Self {
        let digest = digest_of(data.as_slice());
        Self {
            media_type,
            digest,
            data,
        }
    }

    /// The media type, such as `image/png`.
    pub fn media_type(&self) -> &Name {
        &self.media_type
    }

    /// The SHA-256 of [`InlineBlob::data`].
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    /// The bytes.
    pub fn data(&self) -> &InlineBytes {
        &self.data
    }
}

/// The wire form of an [`InlineBlob`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InlineBlobWire {
    media_type: Name,
    digest: Digest,
    data: InlineBytes,
}

impl TryFrom<InlineBlobWire> for InlineBlob {
    type Error = String;

    fn try_from(wire: InlineBlobWire) -> Result<Self, String> {
        let actual = digest_of(wire.data.as_slice());
        if actual != wire.digest {
            return Err(format!(
                "the attachment's digest {} is not its data's {actual}",
                wire.digest
            ));
        }
        Ok(Self {
            media_type: wire.media_type,
            digest: wire.digest,
            data: wire.data,
        })
    }
}

/// The SHA-256 of `bytes` as a payload digest.
fn digest_of(bytes: &[u8]) -> Digest {
    let text = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    match Digest::new(&text) {
        Ok(digest) => digest,
        Err(error) => unreachable!("a SHA-256 in lowercase hex is a payload digest: {error}"),
    }
}

/// The bytes of an attachment: one to [`ATTACHMENT_MAX_BYTES`], canonical
/// padded base64 on the wire (see [`InlineBlob`]).
#[derive(Clone, PartialEq, Eq)]
pub struct InlineBytes(Vec<u8>);

impl InlineBytes {
    /// Validate and wrap `bytes`: refuses none and more than
    /// [`ATTACHMENT_MAX_BYTES`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, BoundError> {
        if bytes.is_empty() {
            return Err(BoundError::Empty);
        }
        if bytes.len() > ATTACHMENT_MAX_BYTES {
            return Err(BoundError::TooLong {
                max: ATTACHMENT_MAX_BYTES,
                len: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, unwrapped.
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for InlineBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InlineBytes({} bytes)", self.0.len())
    }
}

impl Serialize for InlineBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64_encode(&self.0))
    }
}

struct InlineBytesVisitor;

impl Visitor<'_> for InlineBytesVisitor {
    type Value = InlineBytes;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "canonical padded base64 of at most {ATTACHMENT_MAX_ENCODED_BYTES} bytes"
        )
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<InlineBytes, E> {
        if text.len() > ATTACHMENT_MAX_ENCODED_BYTES {
            return Err(E::custom(BoundError::TooLong {
                max: ATTACHMENT_MAX_ENCODED_BYTES,
                len: text.len(),
            }));
        }
        let bytes = base64_decode(text).map_err(|why| {
            E::custom(format_args!(
                "attachment data is not canonical padded base64: {why}"
            ))
        })?;
        InlineBytes::new(bytes).map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for InlineBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(InlineBytesVisitor)
    }
}

/// The standard base64 alphabet (RFC 4648 section 4).
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `bytes` as padded base64.
fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let at = |index: usize| u32::from(chunk.get(index).copied().unwrap_or(0));
        let group = (at(0) << 16) | (at(1) << 8) | at(2);
        for symbol in 0..4 {
            if symbol <= chunk.len() {
                let value = (group >> (18 - 6 * symbol)) & 63;
                out.push(char::from(BASE64_ALPHABET[value as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The value of one base64 symbol of the standard alphabet.
fn base64_value(symbol: u8) -> Option<u32> {
    match symbol {
        b'A'..=b'Z' => Some(u32::from(symbol - b'A')),
        b'a'..=b'z' => Some(u32::from(symbol - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(symbol - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode canonical padded base64: a multiple of four symbols, padding only
/// at the end of the last group and zero bits after the data, so a byte
/// string has exactly one spelling.
fn base64_decode(text: &str) -> Result<Vec<u8>, &'static str> {
    let symbols = text.as_bytes();
    if !symbols.len().is_multiple_of(4) {
        return Err("its length is not a multiple of four");
    }
    let groups = symbols.len() / 4;
    let mut out = Vec::with_capacity(groups * 3);
    for (index, group) in symbols.chunks(4).enumerate() {
        let padding = if index + 1 == groups {
            group
                .iter()
                .rev()
                .take_while(|symbol| **symbol == b'=')
                .count()
        } else {
            0
        };
        if padding > 2 {
            return Err("it has more than two padding symbols");
        }
        let mut bits = 0u32;
        for (position, symbol) in group.iter().enumerate() {
            let value = if position >= 4 - padding {
                0
            } else {
                base64_value(*symbol).ok_or("a symbol is outside the standard alphabet")?
            };
            bits = (bits << 6) | value;
        }
        let [_, first, second, third] = bits.to_be_bytes();
        match padding {
            0 => out.extend_from_slice(&[first, second, third]),
            1 if third == 0 => out.extend_from_slice(&[first, second]),
            2 if second == 0 && third == 0 => out.push(first),
            _ => return Err("the bits after the data are not zero"),
        }
    }
    Ok(out)
}

/// Which model and engine produced an opaque reasoning block. Throttle
/// replays a block only for the same served model and engine kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningOrigin {
    /// The model Throttle served the block's call with.
    pub served_model: ModelRef,
    /// The model family, as Throttle names it.
    pub family: Name,
    /// The engine kind, never an engine instance or generation, so a block
    /// replays after a restart or a crash recovery.
    pub engine: Engine,
    /// The provider's response id, when it gave one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub response_id: Option<Opaque>,
}

/// Who wrote a [`PromptMessage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PromptRole {
    /// System instructions.
    System,
    /// The person driving the thread.
    User,
    /// The model.
    Assistant,
    /// The result of the tool call `call_id`: the shape of every result the
    /// engine sends.
    Tool {
        /// The model's call id the result answers.
        call_id: Id,
        /// The result is an error (VIBE-3628): the call was denied by the
        /// person or refused by the engine, and the message's text is the
        /// product's fixed sentence for that decision. The engine sets it ONLY
        /// from its own decision record, never from a tool's output, its exit
        /// code or anything the model sent, so a tool that ran and failed
        /// stays an ordinary result. A renderer writes the provider's error
        /// mark from it. A result has exactly one carrier: this flag for a
        /// Tool-role message, [`Part::ToolResult`]'s for a result inside a
        /// User-role message. Additive: written only when set; an absent
        /// member reads as `false`, and an explicit `false` or `null` is
        /// refused (record word 4's absent-only rule).
        #[serde(
            default,
            deserialize_with = "crate::ident::only_true",
            skip_serializing_if = "std::ops::Not::not"
        )]
        is_error: bool,
    },
}

/// A tool the model may call. At every member bound its encoding is
/// 1,375,340 bytes, measured by `tool_spec_members_max_fill_and_one_over`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    /// The tool's name.
    pub name: Name,
    /// What it does, for the model.
    pub description: Content,
    /// The JSON Schema text of the tool's arguments, from its descriptor
    /// (SPEC-TOOLS section 3.4). `None` when the descriptor has none, and in
    /// messages written before this field.
    #[serde(default)]
    pub input_schema: Option<ToolInputSchema>,
}

impl ToolSpec {
    /// Validate all descriptor members without truncating their contents.
    pub fn new(
        name: &str,
        description: &str,
        input_schema: Option<String>,
    ) -> Result<Self, BoundError> {
        Ok(Self {
            name: Name::new(name)?,
            description: Content::new(description)?,
            input_schema: input_schema.map(ToolInputSchema::new).transpose()?,
        })
    }
}

/// JSON Schema text bounded by its JSON string encoding, including quotes
/// and escapes. Schema semantics are validated by the provider adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolInputSchema(String);

impl ToolInputSchema {
    /// Refuse text whose encoding exceeds [`TOOL_INPUT_SCHEMA_MAX_BYTES`].
    pub fn new(text: impl Into<String>) -> Result<Self, BoundError> {
        let text = text.into();
        check_tool_call_arguments(&text)?;
        Ok(Self(text))
    }

    /// Borrow the original schema text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the original schema text.
    pub fn into_string(self) -> String {
        self.0
    }

    /// Encoded size in bytes, including quotes and escapes.
    pub fn encoded_len(&self) -> usize {
        json_string_len(&self.0)
    }
}

impl std::ops::Deref for ToolInputSchema {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl Serialize for ToolInputSchema {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ToolInputSchema {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SchemaVisitor;
        impl Visitor<'_> for SchemaVisitor {
            type Value = ToolInputSchema;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a string of at most {TOOL_INPUT_SCHEMA_MAX_BYTES} bytes encoded"
                )
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
                check_tool_call_arguments(text).map_err(E::custom)?;
                Ok(ToolInputSchema(text.to_owned()))
            }

            fn visit_string<E: de::Error>(self, text: String) -> Result<Self::Value, E> {
                ToolInputSchema::new(text).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(SchemaVisitor)
    }
}

/// The controls of one model call. Every field comes from a registry key on
/// the engine side. `None`, or an empty list, means the key set nothing:
/// Throttle never fills it in, sends the control to the provider as absent,
/// lists it as absent on its request record and defaults nothing silently.
/// The engine validates the controls against the catalogue's
/// [`ModelControls`] before it sends them.
///
/// ```
/// use hv_contracts::ports::inference::RequestControls;
///
/// let unset = RequestControls::default();
/// assert_eq!(unset.effort, None);
/// assert!(unset.stop.is_empty());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestControls {
    /// The reasoning effort.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Effort>,
    /// The reasoning budget, in tokens.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub thinking_budget: Option<u64>,
    /// Whether and how the provider summarises its reasoning.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub reasoning_summary: Option<ReasoningSummary>,
    /// How long the answer is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub verbosity: Option<Verbosity>,
    /// The sampling temperature, in thousandths: no float on the wire.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub temperature_milli: Option<u32>,
    /// The nucleus sampling mass, in thousandths.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub top_p_milli: Option<u32>,
    /// The top-k sampling bound.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub top_k: Option<u32>,
    /// The output limit, in tokens.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub max_output_tokens: Option<u64>,
    /// The stop sequences.
    pub stop: BoundedVec<ShortText, STOP_MAX>,
    /// Which tool the model must or may call.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tool_choice: Option<ToolChoice>,
    /// Whether the model may call tools in parallel.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub parallel_tool_calls: Option<bool>,
    /// The answer's format.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub response_format: Option<ResponseFormat>,
    /// The service tier asked for: a preference, since Throttle chooses the
    /// tier (T9).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub service_tier: Option<ServiceTier>,
    /// The provider betas asked for.
    pub betas: BoundedVec<Name, BETAS_MAX>,
    /// Family-specific options, each name at most once, validated against
    /// the options [`ModelControls::family_options`] declares. A repeated or
    /// undeclared name, or a value outside its declaration, is refused with
    /// [`InferenceRefusal::FamilyOptionsInvalid`]. Never a generic value.
    pub family_options: BoundedVec<(Name, OptionScalar), FAMILY_OPTIONS_MAX>,
}

wire_enum! {
    /// A reasoning effort. The concrete levels are Throttle's effort ladder.
    /// A forwarded `hyperthink` is sent as the level [`ModelControls`]
    /// marks `family_max` at the request's `catalog_revision`.
    pub enum Effort {
        /// Low.
        Low = "low",
        /// Medium.
        Medium = "medium",
        /// High.
        High = "high",
        /// Extra high.
        Xhigh = "xhigh",
        /// The provider level named `max`.
        Max = "max",
        /// The family's maximum, whichever level that is.
        Hyperthink = "hyperthink",
    }
}

wire_enum! {
    /// Whether and how the provider summarises its reasoning.
    pub enum ReasoningSummary {
        /// No summary.
        None = "none",
        /// The provider's choice.
        Auto = "auto",
        /// A short summary.
        Concise = "concise",
        /// A detailed summary.
        Detailed = "detailed",
    }
}

wire_enum! {
    /// How long an answer is.
    pub enum Verbosity {
        /// Short.
        Low = "low",
        /// Medium.
        Medium = "medium",
        /// Long.
        High = "high",
    }
}

wire_enum! {
    /// A service tier preference. Throttle chooses the tier it uses (T9).
    pub enum ServiceTier {
        /// The provider's default choice.
        Auto = "auto",
        /// The standard tier.
        Standard = "standard",
        /// The priority tier, faster and dearer.
        Priority = "priority",
        /// The flexible tier, slower and cheaper.
        Flex = "flex",
    }
}

/// Which tool the model must or may call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ToolChoice {
    /// The model decides.
    Auto,
    /// No tool.
    None,
    /// Some tool.
    Required,
    /// This tool.
    Named {
        /// The tool.
        tool: Name,
    },
}

/// The format of an answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ResponseFormat {
    /// Text.
    Text,
    /// JSON that meets a schema, carried inline.
    JsonSchema {
        /// The schema's name.
        name: Name,
        /// The schema, as JSON text. The port never decodes it into a
        /// generic value.
        schema: Content,
        /// Whether the provider must keep to the schema exactly.
        strict: bool,
    },
}

/// The value of one family option: a closed set of scalars, never a generic
/// value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OptionScalar {
    /// A switch.
    Bool(bool),
    /// An integer.
    Integer(i64),
    /// A fixed-point number, in thousandths.
    Milli(u32),
    /// One of the option's declared choices.
    Name(Name),
}

wire_enum! {
    /// One control of [`RequestControls`], spelled as its field is named.
    pub enum Control {
        /// [`RequestControls::effort`].
        Effort = "effort",
        /// [`RequestControls::thinking_budget`].
        ThinkingBudget = "thinking_budget",
        /// [`RequestControls::reasoning_summary`].
        ReasoningSummary = "reasoning_summary",
        /// [`RequestControls::verbosity`].
        Verbosity = "verbosity",
        /// [`RequestControls::temperature_milli`].
        TemperatureMilli = "temperature_milli",
        /// [`RequestControls::top_p_milli`].
        TopPMilli = "top_p_milli",
        /// [`RequestControls::top_k`].
        TopK = "top_k",
        /// [`RequestControls::max_output_tokens`].
        MaxOutputTokens = "max_output_tokens",
        /// [`RequestControls::stop`].
        Stop = "stop",
        /// [`RequestControls::tool_choice`].
        ToolChoice = "tool_choice",
        /// [`RequestControls::parallel_tool_calls`].
        ParallelToolCalls = "parallel_tool_calls",
        /// [`RequestControls::response_format`].
        ResponseFormat = "response_format",
        /// [`RequestControls::service_tier`].
        ServiceTier = "service_tier",
        /// [`RequestControls::betas`].
        Betas = "betas",
        /// [`RequestControls::family_options`].
        FamilyOptions = "family_options",
    }
}

/// One event of a model call.
///
/// The engine pulls one event at a time and moves it into the turn, so the
/// size of the completion outcome is not worth an allocation per event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InferenceEvent {
    /// An identical repeat of a settled operation, emitted once and first.
    /// Only recorded metadata follows: no text, reasoning or tool content.
    /// Usage belongs to `original_request_id`, never to this delivery.
    Redelivered {
        /// The original terminal's request id, also the usage dedupe key.
        original_request_id: Id,
        /// This delivery's own serve-loop request id.
        request_id: Id,
        /// The operation both requests name.
        operation_id: OperationId,
        /// What is re-served.
        content: RedeliveredContent,
    },
    /// A chunk of the answer's text. Its wire encoding remains the original
    /// `{"text_delta":"..."}` shape.
    #[serde(
        serialize_with = "serialize_text_delta",
        deserialize_with = "deserialize_text_delta"
    )]
    TextDelta {
        /// The bounded text chunk.
        text: Content,
    },
    /// A chunk of readable or summary reasoning (PRD section 5B.19).
    ReasoningDelta {
        /// Readable or summary.
        form: ReasoningForm,
        /// The chunk.
        text: Content,
    },
    /// An opaque reasoning block. Only its size, scope and reference cross
    /// this port; the block stays with Throttle (PRD RKT-CM-6, T12).
    /// Throttle replays it for a later [`Part::Reasoning`] that presents
    /// `block_ref` only when the served model, the engine kind, the scope
    /// and the principal and session attribution all match. Any other
    /// presentation, including one from another session or principal, is
    /// refused with [`InferenceRefusal::ReasoningBlockUnavailable`] and never
    /// reveals whether the block exists. A fork within one session tree keeps
    /// the session attribution, so it replays.
    OpaqueReasoning {
        /// The stored block's size, in bytes.
        bytes: u64,
        /// Throttle's current scope for this call (T12), when it gives one.
        reasoning_scope: Option<String>,
        /// Throttle's reference to the block: stable, bounded and opaque to
        /// the engine, which journals it instead of the bytes.
        block_ref: Id,
    },
    /// Provisional arguments of a streamed tool call (L15): the next chunk
    /// of the arguments as the provider streams them, in order, for display
    /// only. Provisional arguments never run: only the call's
    /// [`InferenceEvent::ToolCall`] carries the arguments that may run, and
    /// those need not equal the concatenated chunks, since a provider may
    /// revise them before the call closes. A call may have no chunks at all.
    ToolCallDelta {
        /// The model's call id, the one its [`InferenceEvent::ToolCall`]
        /// will carry.
        call_id: Id,
        /// The tool.
        tool: String,
        /// The next chunk of the provisional arguments.
        arguments_delta: String,
    },
    /// The model calls a tool: the final-arguments signal (L15). Throttle
    /// sends it at most once per `call_id`, after the provider closed the
    /// call, with the complete arguments; the engine may run a tool only on
    /// this event, never on [`InferenceEvent::ToolCallDelta`]. A second
    /// `ToolCall` for one `call_id` is a protocol fault that never runs the
    /// tool twice, and a stream that completes while a call it opened with a
    /// delta has no `ToolCall` is a protocol fault: the open call never
    /// runs.
    ToolCall {
        /// The model's call id.
        call_id: Id,
        /// The tool. The call id and the tool are bounded as
        /// [`Part::ToolUse`] carries them back.
        tool: Name,
        /// The arguments, as the model gave them: at most
        /// [`TOOL_CALL_ARGUMENTS_MAX_BYTES`] encoded, so the event, every
        /// member at its bound, is one line within
        /// [`INFERENCE_EVENT_LINE_MAX_BYTES`].
        arguments: ToolCallArguments,
        /// A one-line form of the call, for a person.
        summary: Label,
    },
    /// The model Throttle serves this call with (PRD section 5B.19: the
    /// served model is reported, never copied from the requested one).
    ServedModel(ModelRef),
    /// The call finished.
    Completed(InferenceOutcome),
    /// The call failed.
    Failed {
        /// A snake_case reason (contract value `exec.exit_reasons` where one
        /// applies).
        reason: Name,
        /// Whether the same call may be retried.
        retryable: bool,
    },
    /// The stream was cut before the call finished (PRD section 5B.17,
    /// "Stream cut mid-response").
    Interrupted,
    /// Throttle reports an attempt as it ends: a retry it made, or the
    /// serving attempt. The engine records it and never sends an attempt
    /// again on its own (settings invariant `retry.pool_exhaustion_429 =
    /// honour_never_resend`, PRD RKT-CE-8). A call that was not admitted
    /// ([`InferenceError::Capacity`] with cause `pool` or `concurrency`) had
    /// no attempt: when the refusal carries a hint the engine sends the call
    /// again once the hint has passed, until `exec.wait_bound_s` has passed
    /// since the first refusal; with no hint it sends the call again on its
    /// own schedule inside that bound, after one second, doubling to thirty.
    /// A call refused for `budget` is never sent again.
    Attempt(AttemptFact),
    /// The served route, when Throttle reports it before the call completes
    /// (T3).
    ServedRoute(ServedRoute),
}

// Keep the original newtype variant's wire encoding while exposing a named,
// bounded member to producers. Decoding still invokes Content's visitor.
fn serialize_text_delta<S: Serializer>(text: &Content, serializer: S) -> Result<S::Ok, S::Error> {
    text.serialize(serializer)
}

fn deserialize_text_delta<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Content, D::Error> {
    Content::deserialize(deserializer)
}

/// The arguments of a model's tool call, as the model gave them: text whose
/// JSON encoding, quotes and escapes included, is at most
/// [`TOOL_CALL_ARGUMENTS_MAX_BYTES`]. The bound is on the encoding because
/// the encoding is what the event line carries: a quote or a backslash takes
/// two bytes, a control character up to six. [`ToolCallArguments::new`] and
/// decoding refuse longer arguments with [`BoundError::TooLong`], whose
/// `len` is the encoded length. They are otherwise as the model wrote them,
/// and may be empty.
///
/// ```
/// use hv_contracts::ident::BoundError;
/// use hv_contracts::ports::inference::{TOOL_CALL_ARGUMENTS_MAX_BYTES, ToolCallArguments};
///
/// let arguments = ToolCallArguments::new(r#"{"cmd":"ls"}"#).unwrap();
/// // Twelve bytes of text; each quote is escaped, and the string is quoted.
/// assert_eq!(arguments.encoded_len(), 18);
///
/// let past = "x".repeat(TOOL_CALL_ARGUMENTS_MAX_BYTES - 1);
/// assert_eq!(
///     ToolCallArguments::new(past),
///     Err(BoundError::TooLong {
///         max: TOOL_CALL_ARGUMENTS_MAX_BYTES,
///         len: TOOL_CALL_ARGUMENTS_MAX_BYTES + 1,
///     })
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCallArguments(String);

impl ToolCallArguments {
    /// Check and wrap `text`: refused with [`BoundError::TooLong`] when its
    /// encoding passes [`TOOL_CALL_ARGUMENTS_MAX_BYTES`].
    pub fn new(text: impl Into<String>) -> Result<Self, BoundError> {
        let text = text.into();
        check_tool_call_arguments(&text)?;
        Ok(Self(text))
    }

    /// The arguments' text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The arguments' text, unwrapped.
    pub fn into_string(self) -> String {
        self.0
    }

    /// The length of the arguments' JSON encoding, in bytes, quotes and
    /// escapes included: at most [`TOOL_CALL_ARGUMENTS_MAX_BYTES`].
    pub fn encoded_len(&self) -> usize {
        json_string_len(&self.0)
    }
}

impl AsRef<str> for ToolCallArguments {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// The length of `text`'s JSON string encoding as this crate writes it
/// (`serde_json`'s), quotes and escapes included, counted without keeping
/// the bytes.
fn json_string_len(text: &str) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    match serde_json::to_writer(&mut count, text) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

/// Refuse `text` when its encoding passes [`TOOL_CALL_ARGUMENTS_MAX_BYTES`].
fn check_tool_call_arguments(text: &str) -> Result<(), BoundError> {
    let len = json_string_len(text);
    if len > TOOL_CALL_ARGUMENTS_MAX_BYTES {
        return Err(BoundError::TooLong {
            max: TOOL_CALL_ARGUMENTS_MAX_BYTES,
            len,
        });
    }
    Ok(())
}

impl Serialize for ToolCallArguments {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Decodes [`ToolCallArguments`] from a borrowed `&str`, so arguments past
/// the bound are refused before they are copied.
struct ToolCallArgumentsVisitor;

impl Visitor<'_> for ToolCallArgumentsVisitor {
    type Value = ToolCallArguments;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a string of at most {TOOL_CALL_ARGUMENTS_MAX_BYTES} bytes encoded"
        )
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<ToolCallArguments, E> {
        check_tool_call_arguments(value).map_err(E::custom)?;
        Ok(ToolCallArguments(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<ToolCallArguments, E> {
        ToolCallArguments::new(value).map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for ToolCallArguments {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(ToolCallArgumentsVisitor)
    }
}

wire_enum! {
    /// What a settled operation's redelivery contains. The engine journal
    /// owns content; the inference route retains metadata only.
    pub enum RedeliveredContent {
        /// Recorded served model, attempts and terminal; no content replay.
        MetadataOnly = "metadata_only",
    }
}

/// How a call finished.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "InferenceOutcomeWire")]
pub struct InferenceOutcome {
    /// The model Throttle served.
    pub served_model: ModelRef,
    /// The tokens the call used, as far as they are known.
    pub usage: Usage,
    /// Throttle's request id, the join key for its accounting (PRD section
    /// 5B.6).
    pub request_id: Option<Id>,
    /// What actually served the call (T3).
    #[serde(default)]
    pub route: Option<ServedRoute>,
    /// Throttle's cache decision. `None` means the receipt is unknown and is
    /// recorded as such (PRD RKT-CE-4).
    #[serde(default)]
    pub cache: Option<CacheDecisionReceipt>,
    /// Every attempt Throttle made for the call (T1, T3).
    #[serde(default)]
    pub attempts: Vec<AttemptFact>,
    /// The call's settlement, when Throttle reports one (T3).
    #[serde(default)]
    pub settlement: Option<Settlement>,
    /// The echoed `turn_key` attribution: the second join key.
    #[serde(default)]
    pub turn_key: Option<String>,
    /// What Throttle did with each control and reasoning part. An outcome
    /// without this member decodes to an empty receipt, which reads as all
    /// unknown.
    #[serde(default)]
    pub controls: ControlsReceipt,
    /// What Throttle decided for each provider artefact the request
    /// presented, one disposition per artefact (L11 wave 1, ruling Q1). The
    /// engine journals the list, every drop included. Additive: absent when
    /// empty, and an outcome without the member decodes to an empty list,
    /// which names no artefact, so every presented artefact reads as
    /// unknown, never as sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replay: Vec<ReplayDisposition>,
    /// Why the provider stopped the reply, normalized from the provider's
    /// own word (VIBE-3682 item 2). Additive: absent means "not reported"
    /// (an older writer, or a word outside the set, never guessed), and a
    /// present `null` is refused. A reply cut at its output limit is
    /// [`StopReason::OutputLimit`]; no other value means "cut". An older
    /// decoder refuses an outcome that carries it (`deny_unknown_fields`),
    /// so the reader lands with or before the writer.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub stop: Option<StopReason>,
    /// Why the provider declined the call, when it did (VIBE-3682 repair
    /// item 2): present only with [`StopReason::Refused`], and the decoder
    /// refuses it beside any other stop or without one. A refused stop
    /// without it reads as category [`RefusalCategory::Unstated`]. Additive
    /// and absent-only: a present `null` is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub refusal: Option<ProviderRefusal>,
}

/// The decoded members of an [`InferenceOutcome`] before the refusal's rule
/// is checked: the same members with the same decoding.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InferenceOutcomeWire {
    /// The model Throttle served.
    served_model: ModelRef,
    /// The tokens the call used, as far as they are known.
    usage: Usage,
    /// Throttle's request id, the join key for its accounting (PRD section
    /// 5B.6).
    request_id: Option<Id>,
    /// What actually served the call (T3).
    #[serde(default)]
    route: Option<ServedRoute>,
    /// Throttle's cache decision. `None` means the receipt is unknown and is
    /// recorded as such (PRD RKT-CE-4).
    #[serde(default)]
    cache: Option<CacheDecisionReceipt>,
    /// Every attempt Throttle made for the call (T1, T3).
    #[serde(default)]
    attempts: Vec<AttemptFact>,
    /// The call's settlement, when Throttle reports one (T3).
    #[serde(default)]
    settlement: Option<Settlement>,
    /// The echoed `turn_key` attribution: the second join key.
    #[serde(default)]
    turn_key: Option<String>,
    /// What Throttle did with each control and reasoning part. An outcome
    /// without this member decodes to an empty receipt, which reads as all
    /// unknown.
    #[serde(default)]
    controls: ControlsReceipt,
    /// What Throttle decided for each provider artefact the request
    /// presented, one disposition per artefact (L11 wave 1, ruling Q1). The
    /// engine journals the list, every drop included. Additive: absent when
    /// empty, and an outcome without the member decodes to an empty list,
    /// which names no artefact, so every presented artefact reads as
    /// unknown, never as sent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    replay: Vec<ReplayDisposition>,
    /// Why the provider stopped the reply, normalized from the provider's
    /// own word (VIBE-3682 item 2). Additive: absent means "not reported"
    /// (an older writer, or a word outside the set, never guessed), and a
    /// present `null` is refused. A reply cut at its output limit is
    /// [`StopReason::OutputLimit`]; no other value means "cut". An older
    /// decoder refuses an outcome that carries it (`deny_unknown_fields`),
    /// so the reader lands with or before the writer.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    stop: Option<StopReason>,
    /// As [`InferenceOutcome::refusal`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    refusal: Option<ProviderRefusal>,
}

/// The sentence of an outcome whose refusal is not beside a refused stop.
pub const REFUSAL_OUTSIDE_REFUSED_STOP: &str =
    "a refusal is present only when the reply stopped as refused";

impl TryFrom<InferenceOutcomeWire> for InferenceOutcome {
    type Error = &'static str;

    fn try_from(wire: InferenceOutcomeWire) -> Result<Self, Self::Error> {
        if wire.refusal.is_some() && wire.stop != Some(StopReason::Refused) {
            return Err(REFUSAL_OUTSIDE_REFUSED_STOP);
        }
        Ok(Self {
            served_model: wire.served_model,
            usage: wire.usage,
            request_id: wire.request_id,
            route: wire.route,
            cache: wire.cache,
            attempts: wire.attempts,
            settlement: wire.settlement,
            turn_key: wire.turn_key,
            controls: wire.controls,
            replay: wire.replay,
            stop: wire.stop,
            refusal: wire.refusal,
        })
    }
}

wire_enum! {
    /// Why the provider stopped a reply: one closed set over every
    /// provider's own words (VIBE-3682 item 2). The writer maps a provider
    /// word it knows and leaves [`InferenceOutcome::stop`] absent for any
    /// other.
    pub enum StopReason {
        /// The model finished its reply.
        EndTurn = "end_turn",
        /// The reply's output token limit cut it. The turn reason of the
        /// same word (`rocket_app::outcome::OUTPUT_LIMIT`, behind the
        /// `conv-rocket-app` feature) names it to a person.
        OutputLimit = "output_limit",
        /// The model stopped to call a tool.
        ToolUse = "tool_use",
        /// A requested stop sequence ended the reply.
        StopSequence = "stop_sequence",
        /// The provider declined to continue the reply.
        Refused = "refused",
    }
}

/// Why the provider declined a call (VIBE-3682 repair item 2): the
/// provider's refusal detail, normalized. Present only beside
/// [`StopReason::Refused`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderRefusal {
    /// The provider's category, as a closed word. Only this member reaches
    /// the instrument line, logs and the service.
    pub category: RefusalCategory,
    /// The provider's explanation, `null` when it gave none. It is outside
    /// text: a reader draws it as text only, after the engine's text
    /// cleaner, never as markup or a command, and it never goes back into a
    /// model request.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub explanation: Option<ShortText>,
}

wire_enum! {
    /// The provider's refusal category: one closed set over the provider's
    /// own words (VIBE-3682 repair item 2). The writer maps a word it knows,
    /// writes [`RefusalCategory::Other`] for any other and
    /// [`RefusalCategory::Unstated`] when the provider names none.
    pub enum RefusalCategory {
        /// The provider's `cyber`.
        Cyber = "cyber",
        /// The provider's `bio`.
        Bio = "bio",
        /// The provider's `frontier_llm`.
        FrontierLlm = "frontier_llm",
        /// The provider's `reasoning_extraction`.
        ReasoningExtraction = "reasoning_extraction",
        /// The provider's `general_harms`.
        GeneralHarms = "general_harms",
        /// A provider word outside this set; the word itself is never
        /// forwarded.
        Other = "other",
        /// The provider named no category.
        Unstated = "unstated",
    }
}

/// What Throttle did with one provider artefact a request presented (L11
/// wave 1; the proposal's `ReplayDisposition`, replacing the stub
/// `ReasoningDisposition::Wrapped`, which nothing produced: ruling Q1, no
/// schema-id bump). Each row names the artefact by its custody reference,
/// [`ProviderArtefact::payload`]. A reasoning loss the outcome records is a
/// fact; an unrecorded loss is a failure (the L11 acceptance rule).
///
/// ```
/// use hv_contracts::ports::inference::ReplayDisposition;
///
/// let json = r#"{"dropped_account_bound":{"artefact":"art_02"}}"#;
/// let row: ReplayDisposition = serde_json::from_str(json).unwrap();
/// assert_eq!(row.artefact().as_str(), "art_02");
/// assert!(serde_json::from_str::<ReplayDisposition>(r#"{"wrapped":{"artefact":"art_02"}}"#).is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplayDisposition {
    /// Sent to the provider byte for byte.
    Sent {
        /// The artefact.
        artefact: Opaque,
    },
    /// Not sent: the target model cannot read it (another model family, or
    /// the provider reported it dropped).
    DroppedUnreadable {
        /// The artefact.
        artefact: Opaque,
    },
    /// Not sent: the prompt prefix it was produced after has changed.
    DroppedPrefixChanged {
        /// The artefact.
        artefact: Opaque,
    },
    /// Not sent: it is bound to an account other than the one serving the
    /// call (a failover off an account-bound session, L11 default (b)).
    DroppedAccountBound {
        /// The artefact.
        artefact: Opaque,
    },
    /// Not sent because the scope the artefact was produced under
    /// (`artefact_scope`, the token its own `OpaqueReasoning` carried; `None`
    /// when the artefact had no minted scope) is no longer the scope Throttle
    /// serves this call under. The call's current scope is on
    /// [`ServedRoute::reasoning_scope`].
    DroppedScopeChanged {
        /// The artefact.
        artefact: Opaque,
        /// The artefact's own scope token, when it carried one.
        artefact_scope: Option<String>,
    },
    /// Not sent; `with` was sent in its place.
    Substituted {
        /// The artefact.
        artefact: Opaque,
        /// What was sent instead.
        with: ReplaySubstitute,
    },
    /// Not sent, by refusal: the artefact belongs to a turn left open (a
    /// tool call without its result), whose artefacts the provider will not
    /// take back. The engine closes such a turn rather than rewrite it.
    RefusedOpenTurn {
        /// The artefact.
        artefact: Opaque,
    },
}

impl ReplayDisposition {
    /// The custody reference of the artefact the row applies to.
    pub fn artefact(&self) -> &Opaque {
        match self {
            Self::Sent { artefact }
            | Self::DroppedUnreadable { artefact }
            | Self::DroppedPrefixChanged { artefact }
            | Self::DroppedAccountBound { artefact }
            | Self::DroppedScopeChanged { artefact, .. }
            | Self::Substituted { artefact, .. }
            | Self::RefusedOpenTurn { artefact } => artefact,
        }
    }
}

wire_enum! {
    /// The word of a [`ReplayDisposition`] without its custody reference:
    /// one unit variant per disposition. A record that must not carry a
    /// custody handle (the graph's `rocket.reasoning.referenced` fact)
    /// carries this word. Its `From<&ReplayDisposition>` matches every
    /// disposition, so a new disposition does not compile until it has a
    /// word here.
    pub enum ReplayDispositionWord {
        /// [`ReplayDisposition::Sent`].
        Sent = "sent",
        /// [`ReplayDisposition::DroppedUnreadable`].
        DroppedUnreadable = "dropped_unreadable",
        /// [`ReplayDisposition::DroppedPrefixChanged`].
        DroppedPrefixChanged = "dropped_prefix_changed",
        /// [`ReplayDisposition::DroppedAccountBound`].
        DroppedAccountBound = "dropped_account_bound",
        /// [`ReplayDisposition::DroppedScopeChanged`].
        DroppedScopeChanged = "dropped_scope_changed",
        /// [`ReplayDisposition::Substituted`].
        Substituted = "substituted",
        /// [`ReplayDisposition::RefusedOpenTurn`].
        RefusedOpenTurn = "refused_open_turn",
    }
}

impl From<&ReplayDisposition> for ReplayDispositionWord {
    fn from(disposition: &ReplayDisposition) -> Self {
        match disposition {
            ReplayDisposition::Sent { .. } => Self::Sent,
            ReplayDisposition::DroppedUnreadable { .. } => Self::DroppedUnreadable,
            ReplayDisposition::DroppedPrefixChanged { .. } => Self::DroppedPrefixChanged,
            ReplayDisposition::DroppedAccountBound { .. } => Self::DroppedAccountBound,
            ReplayDisposition::DroppedScopeChanged { .. } => Self::DroppedScopeChanged,
            ReplayDisposition::Substituted { .. } => Self::Substituted,
            ReplayDisposition::RefusedOpenTurn { .. } => Self::RefusedOpenTurn,
        }
    }
}

/// What Throttle sent in place of an artefact
/// ([`ReplayDisposition::Substituted`]): a closed set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplaySubstitute {
    /// Another artefact in Throttle's custody that the target reads, such as
    /// OpenRouter `reasoning_details` bridged to `reasoning_content`. A
    /// substitute is never a forged signature: it carries only bytes a
    /// provider issued.
    Artefact {
        /// Its kind.
        kind: ArtefactKind,
        /// Its custody reference.
        payload: Opaque,
    },
    /// The neutral item the journal keeps beside the artefact (a
    /// compaction's summary, or readable reasoning), rendered in the
    /// target's own form.
    Neutral,
}

/// What Throttle did with a request's controls and reasoning parts.
///
/// A control the request set is named in `forwarded`, `refused` or
/// `stripped`. A list control (`stop`, `betas`, `family_options`) is in
/// `forwarded` when Throttle forwarded any of its items; an item named in
/// `refused` or `stripped` was not forwarded. A control the request set that
/// no list names, and a reasoning part with no disposition, read as
/// unknown: the engine never assumes a control was forwarded. A missing
/// receipt is an empty one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlsReceipt {
    /// The controls Throttle sent to the provider.
    pub forwarded: BoundedVec<Control, CONTROLS_MAX>,
    /// The controls Throttle refused. A call Throttle refuses to start ends
    /// in [`InferenceError::Refused`] instead, naming the control or part;
    /// a receipt rides only on a completed call.
    pub refused: BoundedVec<RefusedControl, CONTROLS_MAX>,
    /// The controls Throttle withheld from the provider, each with the
    /// policy that withheld it.
    pub stripped: BoundedVec<StrippedControl, CONTROLS_MAX>,
    /// One disposition per reasoning part, in request order.
    pub reasoning: BoundedVec<ReasoningDisposition, REASONING_DISPOSITIONS_MAX>,
}

/// A control Throttle refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusedControl {
    /// The control.
    pub control: Control,
    /// The beta or the family option, for one item of a list control;
    /// `None` for the control as a whole.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub item: Option<Name>,
    /// Why.
    pub reason: InferenceRefusal,
}

/// A control Throttle withheld from the provider, forwarding the request
/// without it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrippedControl {
    /// The control.
    pub control: Control,
    /// The beta or the family option, for one item of a list control;
    /// `None` for the control as a whole.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub item: Option<Name>,
    /// Why.
    pub reason: StripReason,
    /// The local flag or table row that withheld it.
    pub policy: Name,
}

wire_enum! {
    /// Why Throttle withheld a control.
    pub enum StripReason {
        /// The served model does not take it.
        UnsupportedByModel = "unsupported_by_model",
        /// The route Throttle used does not carry it.
        UnsupportedByRoute = "unsupported_by_route",
        /// A local policy withholds it.
        LocalPolicy = "local_policy",
        /// The catalogue does not know the control for this model. It is
        /// never defaulted.
        CatalogueUnknown = "catalogue_unknown",
    }
}

/// What Throttle did with one [`Part::Reasoning`]. The former `wrapped` row
/// is removed and its word refused (L11 ruling Q1): nothing produced it, and
/// a replay decision is a [`ReplayDisposition`] on the outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReasoningDisposition {
    /// Replayed byte for byte.
    ForwardedVerbatim {
        /// The block.
        block_ref: Id,
    },
    /// Not replayed: nothing was forwarded for the part. The engine lowers
    /// it to an omission and the turn continues.
    Refused {
        /// The block.
        block_ref: Id,
        /// Why.
        reason: InferenceRefusal,
    },
}

wire_enum! {
    /// Why Throttle refused a call, a control or a reasoning part: this
    /// port's closed refusal set. It is not a row set of
    /// [`crate::refusal::RefusalCode`]. Each row is registered in Throttle's
    /// refusal-site registry when the daemon emits it; unification with the
    /// other taxonomies is a reviewed follow-up.
    pub enum InferenceRefusal {
        /// No provider account is connected. A person must connect an account;
        /// waiting for capacity cannot resolve this refusal.
        NoAccountConnected = "no_account_connected",
        /// The encrypted custody adapter is not attached to this installation.
        CustodyNotAttached = "custody_not_attached",
        /// Account connection refused: `provider_unreachable`.
        ProviderUnreachable = "provider_unreachable",
        /// Account connection refused: `confirmation_required`.
        ConfirmationRequired = "confirmation_required",
        /// Account connection refused: `confirmation_expired`.
        ConfirmationExpired = "confirmation_expired",

        /// The account connect attempt was refused: `code_not_accepted`.
        CodeNotAccepted = "code_not_accepted",
        /// The account connect attempt was refused: `no_code`.
        NoCode = "no_code",
        /// The account connect attempt was refused: `oauth_not_allowed_for_organization`.
        OauthNotAllowedForOrganization = "oauth_not_allowed_for_organization",
        /// The requested recording is not a readable Anthropic SSE fixture.
        RecordingInvalid = "recording_invalid",
        /// The recorded provider has no response left for another request.
        RecordingExhausted = "recording_exhausted",

        /// The call carries reasoning parts or a reasoning control, and the
        /// family has only a translated route that would drop the
        /// reasoning.
        ReasoningRouteUnavailable = "reasoning_route_unavailable",
        /// Throttle holds no replayable block for the reference: it expired,
        /// or its served model, engine kind, scope, principal or session
        /// attribution does not match. The row never says which.
        ReasoningBlockUnavailable = "reasoning_block_unavailable",
        /// The served model does not take a control the request set, or the
        /// request names a stale catalogue revision.
        ControlUnsupportedByModel = "control_unsupported_by_model",
        /// The route does not carry a control the request set.
        ControlUnsupportedByRoute = "control_unsupported_by_route",
        /// A family option is repeated, undeclared or out of range.
        FamilyOptionsInvalid = "family_options_invalid",
        /// The request cannot be decoded or rendered on the native route.
        RequestInvalid = "request_invalid",
        /// The operation is held by a request with another payload digest.
        OperationConflict = "operation_conflict",
        /// An identical original is running or its effect remains unknown.
        OperationInCustody = "operation_in_custody",
        /// The stream exceeded its registered aggregate retention bound.
        StreamRetentionExceeded = "stream_retention_exceeded",
    }
}

/// A native-route request refusal (HTTP 400 or 409), before dispatch.
/// Unlike a control or part refusal, it carries request-level detail. A
/// transport maps `refusal` to the port's typed refusal; it must not treat
/// these responses as client admission failures. Operation refusals name
/// the original or running request id in `detail`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceRequestRefusal {
    /// The typed request-level refusal row.
    pub refusal: InferenceRefusal,
    /// Why, for a person, bounded by the shared short-text limit.
    pub detail: ShortText,
}

/// What actually served a call (T3). It names a pool and a capacity class,
/// never an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedRoute {
    /// The Throttle pool.
    pub pool: String,
    /// Throttle's lane label within the pool, opaque here.
    pub lane: Option<String>,
    /// The capacity class that served it.
    pub capacity_class: Option<CapacityClass>,
    /// How many attempts Throttle made.
    pub attempts: u32,
    /// The beta headers the served route stripped or the client withdrew
    /// (T1, T3), as Throttle reports them.
    pub stripped_betas: Vec<String>,
    /// Throttle's current scope for this call (T12), echoed for this response.
    pub reasoning_scope: Option<String>,
    /// The T2 capability epoch the route was served under.
    pub capability_epoch: Option<u64>,
}

/// The kind of capacity that served a call: exactly harness model HC-5
/// item 5's four. A new pool kind takes one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityClass {
    /// A subscription pool.
    Subscription,
    /// An API key pool.
    ApiKey,
    /// Paid overflow capacity, as Throttle labels the route. The engine
    /// records the label; it reads no window or budget.
    Overflow,
    /// Reserved capacity.
    Reserved,
}

/// Throttle's cache decision for one call (owner Throttle). The field names
/// are the contract value `cache_decision_receipt_fields`, spelled exactly as
/// listed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheDecisionReceipt {
    /// The T2 profile Throttle applied.
    pub applied_profile: Option<String>,
    /// A snake_case reason word, in Throttle's vocabulary. Opaque here; the
    /// engine bounds it when it shows it.
    pub reason: String,
    /// The adapter transformation version.
    pub adapter_transformation_version: Option<String>,
    /// The tokens eligible for caching.
    pub eligible_tokens: Option<u64>,
    /// The provider's raw counters.
    pub native_counters: NativeCounters,
    /// Which counters are complete, in Throttle's vocabulary.
    pub completeness_flags: Vec<String>,
    /// Which facts are unknown. Unknown is never reported as zero.
    pub unknowns: Vec<String>,
    /// The cache betas Throttle applied.
    pub applied_cache_betas: Vec<String>,
    /// The betas Throttle stripped.
    pub stripped_betas: Vec<String>,
}

/// A provider's raw counters as reported, without normalization; `None` when
/// not reported (the cache contract, "Token economics").
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NativeCounters {
    /// Input tokens.
    pub input: Option<u64>,
    /// Tokens read from the cache.
    pub cache_read: Option<u64>,
    /// Tokens written to the cache, by billed lifetime.
    pub cache_write: Vec<CacheWriteBucket>,
    /// Output tokens.
    pub output: Option<u64>,
    /// Reasoning tokens.
    pub reasoning: Option<u64>,
    /// A total input that includes cache reads and writes, as some
    /// providers report it.
    pub reported_total_input: Option<u64>,
}

/// Cache writes of one billed lifetime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheWriteBucket {
    /// The billed lifetime in seconds, as the provider reported it; `None`
    /// when it reported none.
    pub lifetime_s: Option<u64>,
    /// The tokens written.
    pub tokens: u64,
}

/// One attempt of a request (T1, T3; the cache contract's attempt facts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptFact {
    /// The attempt's number, from 1.
    pub attempt: u32,
    /// Who made it. A missing owner reads `unattributed`.
    #[serde(default)]
    pub owner: AttemptOwner,
    /// The model it was served by, when it was.
    pub served_model: Option<ModelRef>,
    /// The capacity class it used.
    pub capacity_class: Option<CapacityClass>,
    /// Why it ended, when it was not the serving attempt: a terminal reason
    /// in Throttle's vocabulary.
    pub terminal_reason: Option<String>,
    /// When it started, as Throttle's time in milliseconds.
    pub started_unix_ms: Option<u64>,
    /// How long it took, in milliseconds.
    pub duration_ms: Option<u64>,
    /// Its own counters; the outcome's usage is the normalized whole.
    #[serde(default)]
    pub counters: NativeCounters,
    /// Its settled cost in micros, when known. Each billable attempt
    /// settles once.
    pub settled_micros: Option<i64>,
    /// What the attempt cost and on what basis: the subscription's allocated
    /// fee and the window utilisation it consumed for a subscription
    /// attempt, the paid basis for a paid one (whose money is
    /// `settled_micros`). An attempt without one reads as unknown, never as
    /// free (BEY-7522 wave 1 PR 3, additive).
    #[serde(default)]
    pub cost_basis: Option<AttemptCostBasis>,
}

/// Largest number of provider windows one [`AttemptCostBasis`] reports.
pub const QUOTA_WINDOWS_MAX: usize = 4;

/// Largest window utilisation, in parts per million: the whole window.
pub const QUOTA_PPM_MAX: u32 = 1_000_000;

/// The cost basis of one attempt (BEY-7522 wave 1 PR 3). Every member is
/// unknown when absent, never zero (settings invariant
/// `usage.unknown_as_zero = false`): a subscription attempt whose allocation
/// Throttle's economics did not compute has `allocated_fee: null`, and one
/// whose provider reported no window utilisation has no `quota_movement`.
///
/// ```
/// use hv_contracts::ports::inference::{
///     AttemptCostBasis, CostBasisKind, QuotaMovement, QuotaMovements, QuotaWindow,
/// };
///
/// let unknown = AttemptCostBasis {
///     basis: CostBasisKind::Subscription,
///     allocated_fee: None,
///     quota_movement: Default::default(),
/// };
/// let json = serde_json::to_string(&unknown).unwrap();
/// assert_eq!(json, r#"{"basis":"subscription","allocated_fee":null,"quota_movement":[]}"#);
///
/// // A reading past the whole window, and a window reported twice, are refused.
/// assert!(QuotaMovement::new(QuotaWindow::FiveHour, 0, 1_000_001).is_err());
/// let once = QuotaMovement::new(QuotaWindow::FiveHour, 100_000, 120_000).unwrap();
/// assert!(QuotaMovements::new(vec![once, once]).is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptCostBasis {
    /// Which kind of capacity the cost is measured on.
    pub basis: CostBasisKind,
    /// The subscription's prepaid allocation attributed to the attempt, as
    /// Throttle's economics computes it; `None` where it is not computed.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub allocated_fee: Option<MicroDollars>,
    /// The provider window utilisation the attempt consumed, at most one
    /// movement per window the provider reported before and after it.
    pub quota_movement: QuotaMovements,
}

wire_enum! {
    /// The kind of capacity an attempt's cost is measured on.
    pub enum CostBasisKind {
        /// A subscription: a prepaid allocation and window utilisation.
        Subscription = "subscription",
        /// Paid capacity: the settled micros.
        Paid = "paid",
        /// Throttle cannot say which.
        Unknown = "unknown",
    }
}

/// The utilisation one attempt moved in one provider window, as the
/// provider reported it before and after the attempt, in parts per million
/// of the window: each reading is at most [`QUOTA_PPM_MAX`], on construction
/// and on decode. A reading that did not move is a measured zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "QuotaMovementWire")]
pub struct QuotaMovement {
    window: QuotaWindow,
    before_ppm: u32,
    after_ppm: u32,
}

impl QuotaMovement {
    /// The movement in `window` from `before_ppm` to `after_ppm`; a reading
    /// past [`QUOTA_PPM_MAX`] is refused ([`BoundError::OutOfRange`]).
    pub fn new(window: QuotaWindow, before_ppm: u32, after_ppm: u32) -> Result<Self, BoundError> {
        for value in [before_ppm, after_ppm] {
            if value > QUOTA_PPM_MAX {
                return Err(BoundError::OutOfRange {
                    min: 0,
                    max: u64::from(QUOTA_PPM_MAX),
                    value: u64::from(value),
                });
            }
        }
        Ok(Self {
            window,
            before_ppm,
            after_ppm,
        })
    }

    /// The window.
    pub fn window(&self) -> QuotaWindow {
        self.window
    }

    /// Utilisation before the attempt, in parts per million.
    pub fn before_ppm(&self) -> u32 {
        self.before_ppm
    }

    /// Utilisation after the attempt, in parts per million.
    pub fn after_ppm(&self) -> u32 {
        self.after_ppm
    }
}

/// The wire form of a [`QuotaMovement`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotaMovementWire {
    window: QuotaWindow,
    before_ppm: u32,
    after_ppm: u32,
}

impl TryFrom<QuotaMovementWire> for QuotaMovement {
    type Error = BoundError;

    fn try_from(wire: QuotaMovementWire) -> Result<Self, BoundError> {
        Self::new(wire.window, wire.before_ppm, wire.after_ppm)
    }
}

/// An attempt's window movements: at most [`QUOTA_WINDOWS_MAX`], and at most
/// one per window, on construction and on decode. Encoded as the list.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "BoundedVec<QuotaMovement, QUOTA_WINDOWS_MAX>")]
pub struct QuotaMovements(BoundedVec<QuotaMovement, QUOTA_WINDOWS_MAX>);

impl QuotaMovements {
    /// The movements in `items`, refusing more than [`QUOTA_WINDOWS_MAX`]
    /// and any window reported twice.
    pub fn new(items: Vec<QuotaMovement>) -> Result<Self, QuotaMovementsError> {
        let list = BoundedVec::new(items).map_err(QuotaMovementsError::Bound)?;
        Self::checked(list)
    }

    fn checked(
        list: BoundedVec<QuotaMovement, QUOTA_WINDOWS_MAX>,
    ) -> Result<Self, QuotaMovementsError> {
        let items = list.as_slice();
        for (index, movement) in items.iter().enumerate() {
            if items[..index]
                .iter()
                .any(|earlier| earlier.window == movement.window)
            {
                return Err(QuotaMovementsError::RepeatedWindow(movement.window));
            }
        }
        Ok(Self(list))
    }

    /// The movements, in the order reported.
    pub fn as_slice(&self) -> &[QuotaMovement] {
        self.0.as_slice()
    }

    /// The movements, in the order reported.
    pub fn iter(&self) -> std::slice::Iter<'_, QuotaMovement> {
        self.0.as_slice().iter()
    }

    /// Whether no window was reported.
    pub fn is_empty(&self) -> bool {
        self.0.as_slice().is_empty()
    }

    /// How many windows were reported.
    pub fn len(&self) -> usize {
        self.0.as_slice().len()
    }
}

impl Serialize for QuotaMovements {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl TryFrom<BoundedVec<QuotaMovement, QUOTA_WINDOWS_MAX>> for QuotaMovements {
    type Error = QuotaMovementsError;

    fn try_from(list: BoundedVec<QuotaMovement, QUOTA_WINDOWS_MAX>) -> Result<Self, Self::Error> {
        Self::checked(list)
    }
}

/// Why a list of window movements was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum QuotaMovementsError {
    /// More movements than [`QUOTA_WINDOWS_MAX`].
    #[error("quota_movement: {0}")]
    Bound(BoundError),
    /// One window reported twice.
    #[error("quota_movement: window {0} is reported twice")]
    RepeatedWindow(QuotaWindow),
}

wire_enum! {
    /// A provider utilisation window.
    pub enum QuotaWindow {
        /// The five-hour window.
        FiveHour = "five_hour",
        /// The seven-day window.
        SevenDay = "seven_day",
    }
}

/// Who made an attempt: the contract value `attempt.owner`, plus its
/// `missing` spelling `unattributed`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOwner {
    /// Throttle.
    Throttle,
    /// A compatibility client.
    CompatClient,
    /// The Rocket! engine.
    RocketEngine,
    /// Nobody said.
    #[default]
    Unattributed,
}

/// A call's settlement (T3). A local figure is never shown as settled (PRD
/// RKT-CE-7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settlement {
    /// The settled cost in micros, when known.
    pub micros: Option<i64>,
    /// Where settlement stands.
    pub status: SettlementStatus,
    /// When Throttle stated it, as Throttle's time in milliseconds.
    pub as_of_unix_ms: Option<u64>,
}

/// Where a settlement stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementStatus {
    /// Settled.
    Settled,
    /// Not settled yet.
    Pending,
    /// Throttle cannot state it.
    Unavailable,
}

/// Token counts of one call. `None` means unknown, never zero (settings
/// invariant `usage.unknown_as_zero = false`).
///
/// ```
/// use hv_contracts::ports::inference::Usage;
///
/// let usage = Usage::default();
/// assert_eq!(usage.input_tokens, None);
/// assert_eq!(usage.reasoning_tokens, None);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// Input tokens.
    pub input_tokens: Option<u64>,
    /// Output tokens.
    pub output_tokens: Option<u64>,
    /// Tokens read from the prompt cache.
    pub cache_read_tokens: Option<u64>,
    /// Tokens written to the prompt cache.
    pub cache_write_tokens: Option<u64>,
    /// Reasoning tokens.
    pub reasoning_tokens: Option<u64>,
}

/// Why a call could not start (PRD section 5B.17). Unreachable, Capacity,
/// Refused and NotAdmitted map to a reason of the contract value
/// `exec.exit_reasons`: `throttle_unreachable` when the turn waited for the
/// model service to its bound, `throttle_call_failed` for every end at once;
/// `pool_refused` or `budget_refused`, by the capacity refusal's
/// [`CapacityCause`]; `inference_refused`; and `client_not_admitted`. The last
/// three each map to an error item code of their own snake_case name;
/// `rocket exec` reports them as `composition_refused` or
/// `pinned_route_unavailable`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InferenceError {
    /// Throttle cannot be reached. There is no fallback route.
    #[error("throttle unreachable")]
    Unreachable,
    /// Throttle did not admit the call for capacity: an admission refusal,
    /// answered with HTTP 503 and never 429. `cause` says why and `scope`
    /// whose limit it was; both are required on the wire, so a refusal
    /// without them is refused rather than read as a default. The causes
    /// `pool` and `concurrency` report `pool_refused` (exit 75: retry within
    /// the wait bound); `budget`, of either scope, reports `budget_refused`
    /// (exit 77: a person must act; coordinator ruling, 9 November 2026).
    #[error("{cause} refused ({scope}): {detail}")]
    Capacity {
        /// Why the call was not admitted.
        cause: CapacityCause,
        /// Whose limit refused it.
        scope: CapacityScope,
        /// When to retry, in milliseconds, when Throttle says: for a
        /// concurrency refusal, when a permit in flight is expected back;
        /// for a budget refusal, only when the next UTC boundary is known to
        /// reset the budget. `None` means unknown, never now.
        #[serde(deserialize_with = "crate::ident::nullable")]
        retry_after_ms: Option<u64>,
        /// Why, for a person. Throttle may put a closed word of its own here,
        /// such as [`SETTINGS_REVISION_MISSING`] on a team pool with no
        /// applicable settings revision (cause `pool`, scope `team`;
        /// Integration ruling, 9 November 2026); a detail word is never a
        /// cause.
        detail: ShortText,
        /// Commission-budget figures, present only for a commission budget
        /// refusal. This member is provisional through integration (J13).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        run_budget: Option<RunBudgetState>,
    },
    /// Throttle will not serve the request as asked (`inference_refused`,
    /// with the row in the exit detail). The same request gets the same
    /// answer.
    #[error("inference refused: {refusal}")]
    Refused {
        /// Why: a row of this port's closed refusal set.
        refusal: InferenceRefusal,
        /// The control that caused it, when one did.
        #[serde(deserialize_with = "crate::ident::nullable")]
        control: Option<Control>,
        /// The part that caused it, when one did: its index among every part
        /// of every message of the request, in order from 0.
        #[serde(deserialize_with = "crate::ident::nullable")]
        part_index: Option<u32>,
    },
    /// A request-level refusal with its bounded detail preserved. The engine
    /// reports `request_invalid` and `operation_conflict` with their row and
    /// detail. `operation_in_custody` means effect unknown and is never
    /// auto-resubmitted. Rocket! owns the engine mapping in WP-323.
    #[error("inference request refused: {}: {}", .0.refusal, .0.detail)]
    RequestRefused(InferenceRequestRefusal),
    /// Throttle does not admit this client for the call's class (T9).
    #[error("client not admitted: {reason}")]
    NotAdmitted {
        /// Why, for a person.
        reason: String,
    },
    /// The requested model is not in the qualified catalog.
    #[error("model not in catalog")]
    ModelNotInCatalog,
    /// No placement can serve the named reasoning scope (T12). A mere scope
    /// change is not a refusal; Throttle drops stale artefacts and continues.
    #[error("reasoning scope changed")]
    ReasoningScopeChanged {
        /// The scope Throttle now has, when it has one.
        reasoning_scope: Option<String>,
    },
    /// The request carried the no-substitution marker and the requested
    /// model cannot be served (T2, PRD RKT-UC-18).
    #[error("substitution refused")]
    SubstitutionRefused {
        /// The model asked for.
        requested: ModelRef,
    },
}

wire_enum! {
    /// Why Throttle did not admit a call ([`InferenceError::Capacity`]): a
    /// closed set of admission causes (coordinator ruling, 9 November 2026).
    /// It is not a row set of [`InferenceRefusal`], which says why a request
    /// cannot be served as asked; a cause says the request was not admitted
    /// now. A new admission check takes one of these causes. A cause names
    /// no amount, burn, window or account: the economics stay with Throttle
    /// and Lanes, and a person reads them there.
    pub enum CapacityCause {
        /// The pool cannot take the call now, for a reason other than a cap
        /// or a budget: no account or lane has room, or the limits that
        /// would admit it are not known yet. `rocket exec` reports
        /// `pool_refused`.
        Pool = "pool",
        /// A concurrency cap is full: the call would be one more in flight
        /// than the cap allows, such as a team's per-person cap. `rocket
        /// exec` reports `pool_refused`.
        Concurrency = "concurrency",
        /// A budget is spent: the call's reserved cost would take the
        /// cumulative burn past the budget, such as a team's daily budget or
        /// its overflow cap. `rocket exec` reports `budget_refused`.
        Budget = "budget",
        /// The sealed commission ceiling would be exceeded.
        CommissionBudget = "commission_budget",
    }
}

/// The text of a model call that ended at once, under the code
/// `throttle_call_failed` (VIBE-3832): refused, or not made, at its start.
/// CAD-3768's FINAL line (comment f1862ba1, updatedAt 2026-11-27T00:55:33.500Z),
/// copied by a program from the ticket.
pub const MODEL_CALL_FAILED_SENTENCE: &str =
    "The model call was refused or could not be made · the prompt stays in the conversation";

/// The end of a turn that waited for the model service and reached its
/// bound, a deadline that cut a try in flight included (VIBE-3832): the
/// one meaning of the code `throttle_unreachable`. CAD-3765's FINAL line
/// (comment 50845426, updatedAt 2026-11-27T00:31:22.941Z), copied by a program
/// from the ticket: the engine writes its error item from it, with the time
/// waited in the place of ‹waited›.
pub const MODEL_SERVICE_AWAY_ENDING: &str = "Can't reach the model service · stopped waiting after ‹waited› · the prompt stays in the conversation";

/// The opening words of [`MODEL_SERVICE_AWAY_ENDING`], the row's key: a
/// view keys this ending's form on the code `throttle_unreachable`
/// together with these words (CAD-3765), so the row cannot drift from the
/// sentence. Copied by the same program.
pub const MODEL_SERVICE_AWAY_OPENING: &str = "Can't reach the model service";

/// The message a person reads on the error item of a model call that the
/// commission's own budget refused before it was sent
/// ([`CapacityCause::CommissionBudget`]; VIBE-3644, rocket-ux-mockup's
/// ruling of 21 November 2026). The engine writes the item from this one
/// constant, and a view that must tell this refusal from a daily budget's
/// reads the same constant, never a copy of its words. The refusal's own
/// detail stays the code's, never the message.
pub const COMMISSION_BUDGET_REFUSED_SENTENCE: &str =
    "The budget for this run does not cover the next model call · the call was not sent";

/// The refusal detail of a [`CapacityCause::CommissionBudget`] refusal whose
/// call would take the run past its sealed ceiling: the model service's
/// own word on the wire (throttle `run_budget::REFUSED_DETAIL`). The same
/// cause carries four more details, each with one meaning (throttle-runtime's
/// split, 25 Nov 2026): [`COMMISSION_CALL_UNSETTLED_DETAIL`] (an earlier call
/// was cut off when the model service stopped),
/// [`COMMISSION_CALL_NO_AMOUNT_DETAIL`] (an earlier API-key call ended with no
/// recorded amount), [`COMMISSION_BUDGET_UNREAD_DETAIL`] (the run's spending
/// could not be read) and [`COMMISSION_BUDGET_UNPRICED_DETAIL`] (the call's own
/// model has no price). Only this detail means the budget did not cover the
/// call, so only it takes [`COMMISSION_BUDGET_REFUSED_SENTENCE`]; the others
/// take their own lines ([`commission_refusal_message`]).
pub const COMMISSION_BUDGET_REFUSED_DETAIL: &str = "commission_budget_refused";

/// The detail of a commission's refusal when an earlier call of the run was
/// cut off when the model service stopped, so its cost is not known (throttle
/// `run_budget::CALL_UNSETTLED_DETAIL`).
pub const COMMISSION_CALL_UNSETTLED_DETAIL: &str = "commission_call_unsettled";

/// The detail of a commission's refusal when an earlier API-key call of the
/// run ended with no recorded amount, so its cost is not known (throttle
/// `run_budget::CALL_NO_AMOUNT_DETAIL`).
pub const COMMISSION_CALL_NO_AMOUNT_DETAIL: &str = "commission_call_no_amount";

/// The detail of a commission's refusal when the run's spending could not be
/// read (throttle `run_budget::UNREAD_DETAIL`).
pub const COMMISSION_BUDGET_UNREAD_DETAIL: &str = "commission_budget_unread";

/// The detail of a commission's refusal when the call's own model has no
/// price (throttle `run_budget::UNPRICED_DETAIL`).
pub const COMMISSION_BUDGET_UNPRICED_DETAIL: &str = "commission_budget_unpriced";

// The refusal family's words (CAD-3612, the design master's ruling, final
// on the wording lane's confirmation of 25 Nov 2026). A message is its lines
// joined by a newline, the sentence first: a row draws the first line, an
// expanded view the rest. A view tells the family apart only through
// [`commission_refusal`], never by a copy of these words.

/// The sentence for a call refused because an earlier call's cost is not
/// known, on either road.
pub const COST_UNKNOWN_SENTENCE: &str =
    "The cost of an earlier model call of this run is not known · the call was not sent";

/// The road line for [`COMMISSION_CALL_UNSETTLED_DETAIL`], printed only for it.
pub const COST_UNKNOWN_UNSETTLED_ROAD: &str =
    "The model service stopped while that call was under way.";

/// The road line for [`COMMISSION_CALL_NO_AMOUNT_DETAIL`], printed only for it.
pub const COST_UNKNOWN_NO_AMOUNT_ROAD: &str = "That call ended with no recorded amount.";

/// The way out after [`COST_UNKNOWN_SENTENCE`] and its road line.
pub const COST_UNKNOWN_WAY_OUT: &str = "This run sends no further model call. Commission the work again with hyper run code --commission ‹file›. A larger budget does not change this.";

/// The sentence for [`COMMISSION_BUDGET_UNREAD_DETAIL`].
pub const COST_NOT_READ_SENTENCE: &str =
    "This run's cost so far could not be read · the call was not sent";

/// The way out after [`COST_NOT_READ_SENTENCE`].
pub const COST_NOT_READ_WAY_OUT: &str =
    "The run can go on once its cost can be read. A larger budget does not change this.";

/// What follows the model's name in the sentence for
/// [`COMMISSION_BUDGET_UNPRICED_DETAIL`] ([`model_not_priced_sentence`]).
pub const MODEL_NOT_PRICED_AFTER_NAME: &str =
    " is not priced, so this run's budget cannot count the call · the call was not sent";

/// The sentence for [`COMMISSION_BUDGET_UNPRICED_DETAIL`] where the engine has
/// no model name.
pub const MODEL_NOT_PRICED_UNNAMED: &str =
    "This model is not priced, so this run's budget cannot count the call · the call was not sent";

/// The way out after the unpriced sentence.
pub const MODEL_NOT_PRICED_WAY_OUT: &str =
    "Change the model setting to a model that is priced. A larger budget does not change this.";

/// The one line for a detail of the cause that the engine does not know: never
/// one of the family's sentences and never the refusal's raw machine line.
pub const COMMISSION_CHECK_GENERAL_LINE: &str =
    "The next model call was not sent · the check against this run's budget did not pass";

/// The unpriced sentence with the call's own model named (`pool/model`), or
/// [`MODEL_NOT_PRICED_UNNAMED`] without a name. No refusal carries a model's
/// name: the engine gives the call's own.
pub fn model_not_priced_sentence(model: Option<&str>) -> String {
    match model {
        Some(name) => format!("{name}{MODEL_NOT_PRICED_AFTER_NAME}"),
        None => MODEL_NOT_PRICED_UNNAMED.to_owned(),
    }
}

/// The message the engine writes on the error item of a call refused for
/// [`CapacityCause::CommissionBudget`] with `detail`: its own lines for each of
/// the five details, and [`COMMISSION_CHECK_GENERAL_LINE`] alone for any other.
/// `model` is the call's own model (`pool/model`), named in the unpriced
/// sentence.
pub fn commission_refusal_message(detail: &str, model: Option<&str>) -> String {
    match detail {
        COMMISSION_BUDGET_REFUSED_DETAIL => COMMISSION_BUDGET_REFUSED_SENTENCE.to_owned(),
        COMMISSION_CALL_UNSETTLED_DETAIL => {
            format!(
                "{COST_UNKNOWN_SENTENCE}\n{COST_UNKNOWN_UNSETTLED_ROAD}\n{COST_UNKNOWN_WAY_OUT}"
            )
        }
        COMMISSION_CALL_NO_AMOUNT_DETAIL => {
            format!(
                "{COST_UNKNOWN_SENTENCE}\n{COST_UNKNOWN_NO_AMOUNT_ROAD}\n{COST_UNKNOWN_WAY_OUT}"
            )
        }
        COMMISSION_BUDGET_UNREAD_DETAIL => {
            format!("{COST_NOT_READ_SENTENCE}\n{COST_NOT_READ_WAY_OUT}")
        }
        COMMISSION_BUDGET_UNPRICED_DETAIL => format!(
            "{}\n{MODEL_NOT_PRICED_WAY_OUT}",
            model_not_priced_sentence(model)
        ),
        _ => COMMISSION_CHECK_GENERAL_LINE.to_owned(),
    }
}

/// Which road made a call's earlier cost unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CostUnknownRoad {
    /// [`COMMISSION_CALL_UNSETTLED_DETAIL`]: the model service stopped.
    ModelServiceStopped,
    /// [`COMMISSION_CALL_NO_AMOUNT_DETAIL`]: no recorded amount.
    NoRecordedAmount,
}

/// The case of the refusal family an error item shows
/// ([`commission_refusal`]). The over-budget sentence is not one of them: it
/// keeps its own reading ([`COMMISSION_BUDGET_REFUSED_SENTENCE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommissionRefusal {
    /// An earlier call's cost is not known, by `road`.
    CostUnknown {
        /// The road the message's second line names.
        road: CostUnknownRoad,
    },
    /// The run's cost so far could not be read.
    CostNotRead,
    /// The call's own model is not priced.
    ModelNotPriced,
    /// A detail the engine does not know: the general line.
    General,
}

/// The family case of an error item with `code` and `message`, or `None` for
/// anything else (another code, a daily budget, the over-budget sentence). It
/// reads the message's first line exactly, and for the unknown cost its road
/// line; the named unpriced sentence by its fixed words after a non-empty
/// single-line name.
pub fn commission_refusal(code: &str, message: &str) -> Option<CommissionRefusal> {
    if code != "budget_refused" {
        return None;
    }
    let mut lines = message.split('\n');
    let first = lines.next()?;
    if first == COST_UNKNOWN_SENTENCE {
        let road = match lines.next()? {
            COST_UNKNOWN_UNSETTLED_ROAD => CostUnknownRoad::ModelServiceStopped,
            COST_UNKNOWN_NO_AMOUNT_ROAD => CostUnknownRoad::NoRecordedAmount,
            _ => return None,
        };
        return Some(CommissionRefusal::CostUnknown { road });
    }
    if first == COST_NOT_READ_SENTENCE {
        return Some(CommissionRefusal::CostNotRead);
    }
    if first == MODEL_NOT_PRICED_UNNAMED {
        return Some(CommissionRefusal::ModelNotPriced);
    }
    if let Some(name) = first.strip_suffix(MODEL_NOT_PRICED_AFTER_NAME)
        && !name.is_empty()
    {
        return Some(CommissionRefusal::ModelNotPriced);
    }
    if first == COMMISSION_CHECK_GENERAL_LINE {
        return Some(CommissionRefusal::General);
    }
    None
}

wire_enum! {
    /// Whose limit refused a call ([`InferenceError::Capacity`]). A Just me
    /// install has no team: its pool and concurrency refusals report
    /// `person`, since the local pool belongs to the person. A team server
    /// reports `person` for the per-person cap and `team` for the team's
    /// pool, budget and overflow cap.
    pub enum CapacityScope {
        /// The team's limit.
        Team = "team",
        /// The person's limit.
        Person = "person",
    }
}

/// The closed detail word of a capacity refusal on a team pool that has no
/// applicable settings revision: cause `pool`, scope `team`, no retry time
/// (Integration ruling, 9 November 2026). Throttle writes it in the `detail`
/// of [`InferenceError::Capacity`]. A reader that treats this refusal apart
/// matches on this constant and holds no literal of its own. It is a word in
/// a text member, not a member of a closed list: an older reader shows it as
/// text.
pub const SETTINGS_REVISION_MISSING: &str = "settings_revision_missing";

/// The result of pulling a started model call. This is not a wire type.
///
/// `Event` carries the `InferenceEvent` by value on purpose: a step is transient,
/// consumed by the engine's pull loop the moment it is returned and never stored,
/// and the former `Option<InferenceEvent>` moved the same bytes. Boxing would only
/// add an allocation per event and box patterns to every consumer.
#[must_use]
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamStep {
    /// One complete decoded event.
    Event(InferenceEvent),
    /// Connected, but no complete frame is decoded yet. This carries no content.
    /// It changes no stream or turn state, is never journaled, and never appears
    /// in a conformance fixture. It is never an attempt or usage fact.
    Pending,
    /// The call was refused before any event: what [`InferencePort::start`]
    /// would have returned had it waited for the head. A stream returns it
    /// at most once, as its first step that is not `Pending`, and never
    /// after an `Event`; every later pull returns `Ended`. It is never
    /// journaled as an event and never appears in a conformance fixture.
    /// A transport may still return the same refusal from `start`; both
    /// roads are legal, and the engine reads them as the same refusal.
    Refused(InferenceError),
    /// The stream ended. Every later pull also returns `Ended`.
    Ended,
}

/// A started model call. The engine pulls events until the host must wait.
pub trait InferenceStream {
    /// Pull an event, yield to the host, or report the fused end of the stream.
    /// A stream whose call was refused before any event may say so as its
    /// first step that is not `Pending` ([`StreamStep::Refused`]), and then
    /// ends.
    /// A stream holding a complete decoded event returns it, never `Pending`.
    /// A stream that ends without [`InferenceEvent::Completed`] was cut
    /// (PRD section 5B.17). `Ended` replaces the former `None` result.
    ///
    /// The transport controls the first-event and idle deadlines. `Pending`
    /// never resets or extends either deadline. Expiry returns
    /// `StreamStep::Event(InferenceEvent::Interrupted)`, independent of poll
    /// count, also when the head has not arrived: an expired deadline is never
    /// `Refused`.
    /// After `cancel()`, the next call returns `Ended`, never `Pending` and
    /// never `Refused`.
    fn next_event(&mut self) -> StreamStep;

    /// Close the call upstream. The engine never calls `next_event` after this.
    fn cancel(&mut self);

    /// Why the transport cut the stream, when one of its time limits did
    /// (VIBE-3629): read by the engine at the `Interrupted` it returned,
    /// before the stream is dropped, to choose the cut's sentence. Off the
    /// wire: nothing stored or sent names it, and the stored code stays
    /// `stream_interrupted`. `None`, the default, is today's cut (the idle
    /// bound, a disconnect, a stream with no such limit) and keeps today's
    /// words. A stream that wraps another answers what the inner one does.
    fn cut_cause(&self) -> Option<StreamCut> {
        None
    }

    /// Where the call ended that this stream refused before any event: read
    /// by the engine at the [`StreamStep::Refused`] it returned, before the
    /// stream is dropped, to tell a call of which nothing was sent from one
    /// the service answered. Off the wire: nothing stored or sent names it.
    /// `None`, the default, says nothing: a reader takes it as an outcome it
    /// does not know and never sends the request again on it. A stream that
    /// wraps another answers what the inner one does.
    fn refused_at(&self) -> Option<RefusedAt> {
        None
    }
}

/// Where a refused call ended, as [`InferenceStream::refused_at`] answers
/// it. In-process only: never sent and never stored. Closed: an end no
/// build knows cannot be answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusedAt {
    /// No byte of the request was written: nothing reached the service.
    BeforeSend,
    /// The request was written and the service's answer is the refusal.
    Answered,
}

/// A cut by one of the transport's time limits (VIBE-3629): the cause, the
/// limit that was reached, and so the setting that holds it. In-process
/// only: never sent and never stored; the engine stores only the sentence it
/// chooses by it, which names the limit in the family's duration form and
/// the setting a person can raise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamCut {
    /// Which limit.
    pub cause: StreamCutCause,
    /// The limit's value the stream was built with.
    pub limit: std::time::Duration,
}

/// The time limit that cut a model call's stream (VIBE-3629), as
/// [`InferenceStream::cut_cause`] answers it. Closed: a cause no build knows
/// cannot be answered. The engine chooses the cut's sentence by it; the
/// words are rocket-ux-mockup's, and a cut that names no cause keeps
/// today's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamCutCause {
    /// No content event came before the first-content bound.
    FirstContentTimeLimit,
    /// The call ran past its whole-call bound.
    CallTimeLimit,
}

impl StreamCutCause {
    /// The registered setting that holds this limit (apps/hv-agent's client
    /// settings), named in the cut's sentence because a person's own layer
    /// may raise it.
    pub fn setting(self) -> &'static str {
        match self {
            Self::FirstContentTimeLimit => "throttle.client.first_content_timeout_ms",
            Self::CallTimeLimit => "throttle.client.call_timeout_ms",
        }
    }

    /// The cause's one word, for a log line or a test; never stored and
    /// never sent.
    pub fn word(self) -> &'static str {
        match self {
            Self::FirstContentTimeLimit => "first_content_time_limit",
            Self::CallTimeLimit => "call_time_limit",
        }
    }
}

/// The inference port (PRD RKT-TH-0): start one model call through
/// Throttle.
pub trait InferencePort {
    /// Start `request`. A refusal to start is an [`InferenceError`]: returned
    /// here, or, when the transport does not wait for the head, given as the
    /// returned stream's first step that is not `Pending`
    /// ([`StreamStep::Refused`]). A failure after the start arrives as an
    /// event.
    ///
    /// An error returned HERE says nothing of where the refusal fell: the
    /// engine never sends the request again on it. A transport that knows
    /// the model service was not reached, and nothing of the request was
    /// written, says so through the returned stream instead: its first step
    /// is the refusal, and its [`InferenceStream::refused_at`] answers
    /// [`RefusedAt::BeforeSend`]. Only then does the engine, on
    /// [`InferenceError::Unreachable`], send the same request again within
    /// the run's bound (VIBE-3832; rocket-review's F2).
    fn start(
        &mut self,
        request: InferenceRequest,
    ) -> Result<Box<dyn InferenceStream>, InferenceError>;
}

/// The catalogue read port: Throttle's qualified catalogue with its
/// revision. It is the only catalogue read path, so it has one method. The
/// engine validates a request's controls through it before sending, and the
/// client implements it with Throttle's model list (`GET /v1/models`).
pub trait CatalogReadPort {
    /// The catalogue document. [`InferenceError::Unreachable`] when Throttle
    /// cannot be reached, [`InferenceError::NotAdmitted`] when it does not
    /// admit the client.
    ///
    /// An implementation may answer the document of its last successful read
    /// while it reads again. The document is then at most one read old, and
    /// a read that fails is reported by the next call, not by the one that
    /// was answered. Nothing a caller validates against such a document is
    /// final: Throttle judges the request itself, and its refusal on the
    /// call is the authority.
    fn catalog(&self) -> Result<CatalogDocument, InferenceError>;
}

/// Throttle's qualified catalogue at one revision: every model it serves,
/// with the controls each takes. The data is Throttle's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogDocument {
    /// The catalogue's revision, which a request names as
    /// [`InferenceRequest::catalog_revision`].
    pub revision: CatalogRevision,
    /// The models.
    pub models: BoundedVec<CatalogModel, CATALOG_MODELS_MAX>,
    /// The model named by the connected account, when one exists: the
    /// recorded account's own, or a Claude account's declared provider
    /// default when the catalogue lists it (VIBE-3155). Derived by the daemon
    /// at each seal, stored nowhere.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub default_model: Option<ModelRef>,
}

/// One qualified model of the [`CatalogDocument`], as `hv-inference` serves
/// it (PRD section 5B.8, "Profile"; T2). Rocket! reads it to resolve a
/// requested model and to preview one, and never selects a capacity class
/// from it (T9).
///
/// It absorbs the catalog entry of #93: `model`, `efforts`,
/// `context_window`, `output_reserve` and `admitted` keep their names, and
/// the entry's `capability_epoch` is the document's
/// [`CatalogDocument::revision`]. `aliases` carries the request aliases the
/// entry's resolve method answered, now that the document is the only read.
///
/// The capability record (L11 wave 1; directive 2 of the model-neutrality
/// directives): the engine compiles against these members, never against a
/// model name, and refuses typed when a requirement is unmet. The proposal
/// ("The changes land in five crates", hv-contracts) names `replay_rule`,
/// `binding_scope`, `cache_mechanism`, `thinking_modes`,
/// `tool_choice_under_thinking`, `context_window` (the member above, kept
/// under its name), `tariff` and `interleaved_field`; directive 2 adds
/// `reasoning_mode`, `tool_style`, `strict_schema` and `parallel_tools`.
/// Each closed vocabulary covers every provider Throttle supports: the
/// Anthropic Messages pools, OpenAI Responses, the OpenAI-compatible Chat
/// pools and Gemini. The eleven new members are additive and optional here:
/// absent means the catalogue has not stated the cell, never a default, and
/// the catalogue that refuses a model with a missing required cell (fail
/// closed, L11 item 4) arrives with the catalogue data, not with this
/// contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogModel {
    /// The exact catalog identity; its `effort` is `None`.
    pub model: ModelRef,
    /// The request names Throttle publishes for this model: a requested
    /// model of the same pool named here resolves to it.
    pub aliases: BoundedVec<Name, LIST_MAX>,
    /// The served family's effort ladder, ordered from low to high; may be
    /// empty. The engine compares by membership only.
    pub efforts: BoundedVec<Name, CATALOG_LEVELS_MAX>,
    /// The context window in tokens (external value
    /// `binding.context_window`); `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub context_window: Option<u64>,
    /// The output reserve in tokens (external value
    /// `binding.model_output_reserve`); `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub output_reserve: Option<u64>,
    /// T9's answer for this client class; `false` means
    /// `client_not_admitted`.
    pub admitted: bool,
    /// The controls it takes.
    pub controls: ModelControls,
    /// Which prior turns' artefacts the model must be sent back.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub replay_rule: Option<ReplayRule>,
    /// What the model's artefacts bind to: the replay decision's key.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub binding_scope: Option<BindingScope>,
    /// How the model's provider caches a prompt.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub cache_mechanism: Option<CacheMechanism>,
    /// The thinking modes the model takes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub thinking_modes: Option<BoundedVec<ThinkingMode, THINKING_MODES_MAX>>,
    /// Which tool choices the model takes while it thinks.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub tool_choice_under_thinking: Option<ToolChoiceUnderThinking>,
    /// The model's per-token prices in micro-dollars per million tokens,
    /// integers only: input, cache read, the five-minute and one-hour cache
    /// writes (`cache_creation`, `cache_creation_1h`, `null` where the
    /// provider publishes no one-hour write) and output. The money module's
    /// rate type, which `throttle::pricing` prices with.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub tariff: Option<ApiPriceRates>,
    /// Where an OpenAI-compatible Chat model puts its reasoning on an
    /// assistant message (models.dev `interleaved.field`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub interleaved_field: Option<InterleavedField>,
    /// How the model exposes its reasoning.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub reasoning_mode: Option<ReasoningMode>,
    /// Whether the model calls tools natively.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub tool_style: Option<ToolStyle>,
    /// Whether the model holds tool arguments to a strict input schema
    /// ([`ToolSpec::input_schema`]).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub strict_schema: Option<bool>,
    /// Whether the model may call several tools in one turn.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub parallel_tools: Option<bool>,
}

wire_enum! {
    /// Which prior turns' artefacts a model must be sent back
    /// ([`CatalogModel::replay_rule`]; the proposal's four values).
    pub enum ReplayRule {
        /// None: the provider ignores or refuses replayed artefacts.
        Never = "never",
        /// Those of the current turn only, such as reasoning before a tool
        /// result.
        CurrentTurn = "current_turn",
        /// Every turn's, when the request carries tools.
        AllTurnsWhenTools = "all_turns_when_tools",
        /// Every turn's.
        AllTurns = "all_turns",
    }
}

wire_enum! {
    /// What a model's artefacts bind to ([`CatalogModel::binding_scope`];
    /// the proposal's four values). A replay outside the scope is dropped.
    pub enum BindingScope {
        /// Nothing: any target that reads the kind takes it.
        None = "none",
        /// A set of models that read one another's artefacts.
        ModelSet = "model_set",
        /// The prompt prefix it was produced after.
        Prefix = "prefix",
        /// The account that produced it: the router pins the account.
        Account = "account",
    }
}

/// How a model's provider caches a prompt ([`CatalogModel::cache_mechanism`];
/// the proposal's three mechanisms).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CacheMechanism {
    /// The provider caches a repeated prefix by itself (OpenAI, the
    /// OpenAI-compatible pools).
    AutomaticPrefix,
    /// The request marks cache breakpoints (Anthropic `cache_control`).
    ExplicitBreakpoints {
        /// The most breakpoints one request may mark.
        max: u32,
        /// The cache lifetimes a breakpoint may ask for, in seconds, such
        /// as 300 and 3600. A profile's requested lifetime is validated
        /// against them (L11 ruling Q6).
        ttls: BoundedVec<u64, CACHE_TTLS_MAX>,
    },
    /// A cached-content object Throttle holds (Gemini): an accelerator
    /// whose loss costs money, not correctness.
    CachedObject,
}

wire_enum! {
    /// One way a model may be asked to think
    /// ([`CatalogModel::thinking_modes`]).
    pub enum ThinkingMode {
        /// Thinking off.
        Disabled = "disabled",
        /// A thinking budget in tokens ([`RequestControls::thinking_budget`]).
        BudgetTokens = "budget_tokens",
        /// An effort level ([`RequestControls::effort`]).
        Effort = "effort",
        /// The model decides how much to think.
        Adaptive = "adaptive",
        /// The model always thinks and cannot be turned off.
        AlwaysOn = "always_on",
    }
}

wire_enum! {
    /// Which tool choices a model takes while it thinks
    /// ([`CatalogModel::tool_choice_under_thinking`]).
    pub enum ToolChoiceUnderThinking {
        /// Every [`ToolChoice`].
        All = "all",
        /// Only `auto` and `none`: a forced tool is refused while thinking
        /// (Anthropic extended thinking).
        AutoAndNone = "auto_and_none",
        /// No tools while thinking.
        NoTools = "no_tools",
    }
}

wire_enum! {
    /// Where an OpenAI-compatible Chat model puts its reasoning on an
    /// assistant message ([`CatalogModel::interleaved_field`]; models.dev's
    /// `interleaved.field` values).
    pub enum InterleavedField {
        /// `reasoning_content` (DeepSeek, Kimi).
        ReasoningContent = "reasoning_content",
        /// `reasoning_details` (OpenRouter).
        ReasoningDetails = "reasoning_details",
        /// Nowhere: the model's reasoning is not carried on the message.
        None = "none",
    }
}

wire_enum! {
    /// How a model exposes its reasoning ([`CatalogModel::reasoning_mode`]).
    pub enum ReasoningMode {
        /// The model does not reason.
        None = "none",
        /// Its reasoning text is readable.
        Readable = "readable",
        /// A readable summary, with the reasoning itself opaque.
        Summarized = "summarized",
        /// Opaque only: an artefact and no text.
        Opaque = "opaque",
    }
}

wire_enum! {
    /// Whether a model calls tools natively ([`CatalogModel::tool_style`]).
    pub enum ToolStyle {
        /// Structured tool calls on its wire: Anthropic `tool_use`, OpenAI
        /// function calls, Gemini `functionCall`.
        Native = "native",
        /// The model takes no tools.
        None = "none",
    }
}

/// The revision of the [`CatalogDocument`]: an opaque content revision of
/// the catalogue snapshot: equal snapshots have equal revisions. Compare
/// revisions only for equality, never for order. 0 means no snapshot. A
/// request names the revision its controls were validated against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CatalogRevision(pub u64);

/// What a model takes, as its catalogue entry declares
/// ([`CatalogModel::controls`]), read with the catalogue's
/// [`CatalogRevision`]. The data is Throttle's, sourced from discovery and
/// the provider corpora and never guessed. A control the entry does not list is stripped as
/// [`StripReason::CatalogueUnknown`], never defaulted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelControls {
    /// The controls the model takes.
    pub supported: BoundedVec<Control, CONTROLS_MAX>,
    /// The reasoning forms the model produces.
    pub reasoning_forms: BoundedVec<ReasoningForm, CATALOG_LEVELS_MAX>,
    /// The effort levels the model takes, lowest first. `hyperthink` is not
    /// listed. A forwarded `hyperthink` is sent as the level marked
    /// `family_max` at the request's `catalog_revision`.
    pub effort_levels: BoundedVec<EffortLevel, CATALOG_LEVELS_MAX>,
    /// The ranges of the numeric controls.
    pub ranges: ControlRanges,
    /// The family options the model takes.
    pub family_options: BoundedVec<FamilyOptionSpec, FAMILY_OPTIONS_MAX>,
    /// Where these facts come from.
    pub source: CatalogSource,
}

/// One effort level a model takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffortLevel {
    /// The level.
    pub level: Effort,
    /// Whether it is the family's maximum, the level `hyperthink` asks for.
    pub family_max: bool,
}

/// The ranges of the numeric controls. `None` means the catalogue declares
/// no range for the control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRanges {
    /// [`RequestControls::thinking_budget`], in tokens.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub thinking_budget: Option<ControlRange<u64>>,
    /// [`RequestControls::temperature_milli`], in thousandths.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub temperature_milli: Option<ControlRange<u32>>,
    /// [`RequestControls::top_p_milli`], in thousandths.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub top_p_milli: Option<ControlRange<u32>>,
    /// [`RequestControls::top_k`].
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub top_k: Option<ControlRange<u32>>,
    /// [`RequestControls::max_output_tokens`], in tokens.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub max_output_tokens: Option<ControlRange<u64>>,
}

/// An inclusive range of one numeric control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRange<T> {
    /// The smallest value the model takes.
    pub min: T,
    /// The largest value the model takes.
    pub max: T,
}

/// One family option a model takes: its name, its kind and the values it
/// admits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyOptionSpec {
    /// The option's name.
    pub name: Name,
    /// The kind of scalar it takes.
    pub kind: OptionKind,
    /// The smallest value, for an `integer` or `milli` option.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub min: Option<i64>,
    /// The largest value, for an `integer` or `milli` option.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub max: Option<i64>,
    /// The admitted values, for a `name` option.
    pub choices: BoundedVec<Name, FAMILY_OPTION_CHOICES_MAX>,
}

wire_enum! {
    /// The kind of [`OptionScalar`] a family option takes.
    pub enum OptionKind {
        /// [`OptionScalar::Bool`].
        Bool = "bool",
        /// [`OptionScalar::Integer`].
        Integer = "integer",
        /// [`OptionScalar::Milli`].
        Milli = "milli",
        /// [`OptionScalar::Name`].
        Name = "name",
    }
}

/// Where a [`ModelControls`] comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSource {
    /// The kind of source.
    pub kind: CatalogSourceKind,
    /// Which discovery arm, or which revision of the provider corpus.
    pub reference: Id,
    /// When the source was read, milliseconds since the Unix epoch.
    pub as_of_unix_ms: u64,
}

wire_enum! {
    /// The kind of source a [`ModelControls`] comes from.
    pub enum CatalogSourceKind {
        /// A discovery arm read the provider's model list.
        Discovery = "discovery",
        /// The provider's documentation corpus.
        ProviderCorpus = "provider_corpus",
    }
}

#[cfg(test)]
mod connect_refusal_fixture {
    use super::{InferenceError, InferenceRefusal};

    #[test]
    fn no_account_connected_is_a_closed_refusal_fixture() {
        let fixture =
            r#"{"refused":{"refusal":"no_account_connected","control":null,"part_index":null}}"#;
        let error: InferenceError = serde_json::from_str(fixture).unwrap();
        assert_eq!(
            error,
            InferenceError::Refused {
                refusal: InferenceRefusal::NoAccountConnected,
                control: None,
                part_index: None,
            }
        );
        assert_eq!(serde_json::to_string(&error).unwrap(), fixture);
        assert!(serde_json::from_str::<InferenceRefusal>(r#""no_account""#).is_err());
    }
}

/// Maximum size of a pasted account authorization code, in bytes.
pub const ACCOUNT_CONNECT_CODE_MAX: usize = crate::ident::TEXT_MAX_BYTES;

wire_enum! {
    /// The v1 account provider. Presentation canonicalizes the anthropic alias.
    pub enum ConnectProvider {
        /// Throttle's own Claude OAuth flow.
        Claude = "claude",
        /// A local Anthropic SSE recording owned by the daemon.
        Recorded = "recorded",
    }
}

/// Begin a connection-local account authorization flow.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConnectStart {
    /// The requested provider.
    pub provider: ConnectProvider,
}

/// The public browser destination. The PKCE verifier stays in the daemon.
/// `auth_url` carries only the PKCE challenge and state, never the verifier.
/// A paid start (`start_api_key`) opens no browser flow, so it answers no
/// `auth_url`: the member is absent on the wire, never null.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConnectStarted {
    /// Daemon-issued identity, bound to this socket connection.
    pub operation_id: OperationId,
    /// Public authorization URL with the provider's fixed OAuth parameters;
    /// absent for the paid start, never null (AR-3: `present` refuses null).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub auth_url: Option<ShortText>,
}

/// A separate confirmation accepted only from the admitted owner.
/// The daemon binds it to the connection and measures expiry on its own clock.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonPresentConfirmation {
    /// The operation returned by start on this connection.
    pub operation_id: OperationId,
    /// Presenter's Unix milliseconds; never a grant to extend daemon expiry.
    pub confirmed_unix_ms: u64,
}

/// A bounded secret, serialized only for transport and erased on drop.
/// Debug redacts the value. There is no Display or Clone implementation.
pub struct PastedCode(zeroize::Zeroizing<String>);

impl PastedCode {
    /// Validate an owned paste, including an empty paste for the no_code refusal.
    pub fn new(code: String) -> Result<Self, &'static str> {
        let code = zeroize::Zeroizing::new(code);
        if code.len() > ACCOUNT_CONNECT_CODE_MAX {
            return Err("account connect code exceeds its byte bound");
        }
        Ok(Self(code))
    }

    /// Borrow only for exchange or transport. Never log or echo this value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PastedCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PastedCode([REDACTED])")
    }
}

impl Serialize for PastedCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PastedCode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PasteVisitor;
        impl serde::de::Visitor<'_> for PasteVisitor {
            type Value = PastedCode;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a secret string of at most 4096 bytes")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.len() > ACCOUNT_CONNECT_CODE_MAX {
                    return Err(E::custom("account connect code exceeds its byte bound"));
                }
                PastedCode::new(value.to_owned()).map_err(E::custom)
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                PastedCode::new(value).map_err(E::custom)
            }
        }
        deserializer.deserialize_string(PasteVisitor)
    }
}

/// Submit one paste separately from confirmation, on the same connection.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConnectFinish {
    /// Identity issued by start on this connection.
    pub operation_id: OperationId,
    /// Secret paste. No confirmation field is accepted here.
    pub paste: PastedCode,
}

/// Additive account messages carried by the native route's local socket.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountConnectMessage {
    /// Begin a flow.
    Start(AccountConnectStart),
    /// Begin the separately registered paid-key flow.
    StartApiKey(AccountConnectStart),
    /// Register a local Anthropic SSE recording. This carries no credential
    /// and is admitted without encrypted custody.
    StartRecording {
        /// Absolute path resolved by `hyper` before it reaches the daemon.
        recording: ShortText,
        /// Caller-owned identity for this invocation. Absent for older callers.
        #[serde(
            default,
            deserialize_with = "crate::ident::present",
            skip_serializing_if = "Option::is_none"
        )]
        operation_id: Option<OperationId>,
    },
    /// Read the outcome of the same operation without repeating its effect.
    Lookup(OperationId),
    /// Confirm presence separately from the secret.
    Confirm(PersonPresentConfirmation),
    /// Complete the confirmed flow.
    Finish(AccountConnectFinish),
}

/// The custody statement in an account connection receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountConnectCustody {
    /// The real provider credential is held by encrypted Throttle custody.
    Encrypted,
    /// A recording is public fixture data and carries no secret.
    Recorded,
}

impl std::fmt::Display for AccountConnectCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Encrypted => "Throttle holds it on this machine",
            Self::Recorded => "recorded",
        })
    }
}

impl serde::Serialize for AccountConnectCustody {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Encrypted => {
                use serde::ser::SerializeStruct;
                let mut value = serializer.serialize_struct("AccountConnectCustody", 2)?;
                value.serialize_field("mode", "claude-account")?;
                value.serialize_field("text", "Throttle holds it on this machine")?;
                value.end()
            }
            Self::Recorded => {
                use serde::ser::SerializeStruct;
                let mut value = serializer.serialize_struct("AccountConnectCustody", 2)?;
                value.serialize_field("mode", "recorded")?;
                value.serialize_field("text", "recorded")?;
                value.end()
            }
        }
    }
}

impl<'de> serde::Deserialize<'de> for AccountConnectCustody {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The wire shape: exactly `mode` and `text`; an unknown member refuses
        /// (no untyped value, decision D-T1).
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Statement {
            mode: ShortText,
            text: ShortText,
        }
        let Statement { mode, text } = Statement::deserialize(deserializer)?;
        match (mode.as_str(), text.as_str()) {
            ("claude-account", "Throttle holds it on this machine") => Ok(Self::Encrypted),
            ("recorded", "recorded") => Ok(Self::Recorded),
            _ => Err(serde::de::Error::custom(
                "invalid account custody statement",
            )),
        }
    }
}

/// The custody owner's redacted account projection, shared with account list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectedAccount {
    /// Opaque install-local account reference.
    pub account_ref: crate::account_identity::AccountRef,
    /// Provider-observed email, absent when unavailable.
    pub email: Option<ShortText>,
    /// Revision used by account disconnect.
    pub revision: u64,
    /// Only a provider-observed plan is reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<ShortText>,
}

impl ConnectedAccount {
    /// Registered disconnect command for this opaque reference and revision.
    pub fn disconnect_command(&self) -> Option<String> {
        let reference = self.account_ref.as_str();
        if !reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        Some(format!(
            "hyper inference account disconnect {reference} --expected-revision {}",
            self.revision
        ))
    }
}

/// Public result of durable custody. Credentials never appear here.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConnectReceipt {
    /// Receipt schema identifier.
    pub schema: ShortText,
    /// Identity retained across an uncertain outcome and its lookup.
    pub operation_id: OperationId,
    /// The same redacted account projection used by account list.
    pub account: ConnectedAccount,
    /// Account connection does not measure provider capacity.
    pub availability: ShortText,
    /// The credential custodian's statement.
    pub custody: AccountConnectCustody,
}

wire_enum! {
    /// Account authority refusals never permit an automatic retry.
    pub enum AccountConnectRetryability {
        /// A person must resolve the refusal.
        Final = "final",
    }
}

/// A native refusal row with the same operation identity as the incoming message.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConnectRefusal {
    /// The registered owner word.
    pub code: InferenceRefusal,
    /// Status from the native refusal registry.
    pub status: u16,
    /// The daemon's retry rule.
    pub retryability: AccountConnectRetryability,
    /// Absent only before the daemon issues an operation identity.
    pub operation_id: Option<OperationId>,
    /// Public guidance without provider response text or secret material.
    pub message: ShortText,
}

/// Responses contain public flow state or a closed refusal.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountConnectResponse {
    /// Start accepted.
    Started(AccountConnectStarted),
    /// Confirmation accepted for this connection.
    Confirmed(OperationId),
    /// Durable custody acknowledged the account.
    Connected(AccountConnectReceipt),
    /// The operation did not complete; the row includes its native status.
    Refused(AccountConnectRefusal),
}

/// Operation identity re-exported for account presentation clients.
pub type AccountOperationId = OperationId;
