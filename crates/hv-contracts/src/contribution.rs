//! What an extension package may contribute to the Rocket! engine, by tier
//! (PRD section 5B.13, RKT-PL-1 to RKT-PL-7; `docs/architecture/extensions.md`,
//! "The engine subset").
//!
//! `hypervibe.extension/1` owns the one contribution vocabulary (decision
//! A44). [`ContributionKind`] is its engine-hosted subset, and
//! `hv-extension-sdk`'s `ManifestKind::engine_kind` maps the manifest's kinds
//! onto it. `mcp_server` is a kind of that vocabulary but not of this subset:
//! `hv-capabilities` hosts it and imports a server as `external.mcp` actions,
//! which the engine reaches only through `CapabilityPort`.
//!
//! [`Tier::allows`] is the tier table: the declarative and process tiers
//! allow the kinds it lists, the script tier allows the tools and hooks the
//! QuickJS compatibility adapter hosts (A45 as amended), and the WASM tier
//! allows nothing until a decision row of its own admits it.
//!
//! Types only. The manifest that carries contributions is
//! `hv-extension-sdk`'s; signing, the digest chain, the hosts and activation
//! belong to `hv-capabilities` and `hv-control::registry`. A contribution
//! grants nothing by existing (decision A11): installation, enablement,
//! selection and use are distinct.
//!
//! The types make three authority rules unrepresentable. No contribution
//! has a field for a provider endpoint, key, account, capacity class,
//! Throttle token, cache lifetime or cache field (PRD RKT-TH-0, RKT-SF-2,
//! RKT-CE-4). None can name a grant, a money figure or an adoption mode (PRD
//! RKT-PL-2). A command contribution points at an existing ActionId and
//! cannot define one. A hook result carries a decision, never an effect.
//!
//! Hook events have one enum, the hook port's: `ports::hooks::HookEvent` is
//! the engine's contract (Rocket!'s ruling). A manifest's [`HookEvent`] is an
//! alias table onto it: manifest words that decode to the port's events
//! through [`HookEvent::port_event`], its one definition. The two compaction
//! words decode to the port's compaction events, and the port events no word
//! reaches are [`ENGINE_ONLY_PORT_EVENTS`].
//!
//! Compaction hooks (correction X9 of the architecture lock) are a class of
//! their own: [`HookClass::Compaction`] at [`HookEvent::PreCompaction`] or
//! [`HookEvent::PostCompaction`], and nowhere else. A compaction hook observes,
//! or before the summary call steers it with bounded instructions
//! ([`HookDecision::Steer`]). It never blocks or rewrites, so a package cannot
//! stop compaction. Its input carries references and counts only, never span
//! or summary bytes (L17). All steers of one compaction share one budget, the
//! registered setting [`STEER_BYTES_SETTING`]. No hook runs in compaction until
//! Rocket! builds the hook point (RKT-CM-3, correction X9), which consumes
//! these types.

use serde::{Deserialize, Serialize};

use crate::command;
use crate::ident::{Generation, ShortText, is_payload_digest};
use crate::model::{ModelRef, RequestClass};
use crate::ports::capability::ToolDescriptor;
use crate::ports::hooks::HookEvent as PortHookEvent;

/// The tools the profile agent may use: the contract value
/// `profile_agent.tools` of the Rocket! settings registry (bw-tools
/// `3f5742997d`, PRD RKT-CF-7). It never gains file, shell or network
/// tools.
pub const PROFILE_AGENT_TOOLS: &[&str] = &[
    "config.schema",
    "config.explain",
    "config.evidence",
    "config.propose",
    "config.simulate",
    "config.apply",
    "config.history",
    "config.rollback",
];

/// The agent roles: the contract value `roles` (PRD RKT-UC-1).
pub const ROLES: &[&str] = &[
    "control",
    "implement",
    "review",
    "research",
    "mechanical",
    "fast",
    "oracle",
];

/// The exit code that reads as a block: the contract value
/// `hooks.block_exit_code`, from the Claude hook JSON contract (PRD
/// RKT-PL-1, RKT-PL-7).
pub const HOOK_BLOCK_EXIT_CODE: i32 = 2;

/// The registered setting that bounds the steers of one compaction:
/// `hooks.compaction.steer_bytes = 1024`, in bytes, owned by the plugins
/// lane and stored at workspace scope or wider. Its range ends at
/// [`crate::ident::TEXT_MAX_BYTES`], the bound of the [`ShortText`] a steer
/// carries, so one ceiling holds. Its descriptor is in
/// `docs/contracts/extension/settings-registry.json`, the plugins lane's
/// descriptor document (HVS-FR-15). The budget is a total per compaction:
/// steers are taken in contribution id order, and one that does not fit in
/// what remains is dropped whole, never truncated, and the drop is journaled
/// on the compaction record (correction X9).
pub const STEER_BYTES_SETTING: &str = "hooks.compaction.steer_bytes";

/// The slash words a package may not alias: the ones the Rocket! closure
/// (`docs/implementation/closure/rocket.json`) maps to canonical rows,
/// spelled as the command registry (0.9.0) names them.
pub const RESERVED_SLASH_WORDS: &[&str] = &[
    "config",
    "context",
    "cost",
    "usage",
    "lanes",
    "session",
    "tree",
    "fork",
    "clone",
    "compact",
    "side",
    "settings",
    "hypercode",
    "set",
];

/// The profile agent's name.
const PROFILE_AGENT: &str = "profile";

/// The closed roles of proposal producers (A62). Context selection stays native.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyRole {
    /// Propose a decomposition of work.
    Decomposition,
    /// Propose the resources work touches.
    Footprint,
    /// Propose conflicts between candidates.
    ConflictDetection,
    /// Propose groups of candidates.
    CandidateGrouping,
    /// Propose diagnostic checks.
    DiagnosticSelection,
    /// Propose the order of retrieval results.
    RetrievalRanking,
}

impl StrategyRole {
    /// Every admitted role, in contract order.
    pub const ALL: [Self; 6] = [
        Self::Decomposition,
        Self::Footprint,
        Self::ConflictDetection,
        Self::CandidateGrouping,
        Self::DiagnosticSelection,
        Self::RetrievalRanking,
    ];
}

/// The tier a contribution runs at (PRD section 5B.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Files are data (PRD RKT-PL-1).
    Declarative,
    /// The QuickJS compatibility adapter, and nothing else (PRD RKT-PL-2;
    /// A45 as amended by decision 20 in #501). The adapter runs in a
    /// sandboxed host process with a fresh runtime for every run. A script
    /// has no ambient access: the adapter's host facades over
    /// `CapabilityPort`, Work and Reactor are the only way it reaches files,
    /// exec or fetch, and everything else is denied by default. It hosts
    /// tools and hooks. A command is never script-tier: it aliases an
    /// existing ActionId and defines none (PLG-FR-03), so it stays
    /// declarative. No Node host exists; a Node worker tier needs a decision
    /// row of its own.
    Script,
    /// An isolated process under hv-node containment (PRD RKT-PL-3). A
    /// process tool speaks `hypervibe.capability/1` and reaches the engine
    /// only through `CapabilityPort` (ruling R2, A49). Only an engine speaks
    /// `rocket.app/1`.
    Process,
    /// WASM components. A decision row comes first (PRD RKT-PL-4, A45); until
    /// it exists the tier allows nothing.
    Wasm,
}

impl Tier {
    /// Every tier.
    pub const ALL: [Tier; 4] = [Tier::Declarative, Tier::Script, Tier::Process, Tier::Wasm];

    /// The closed allowance table. A kind outside it is refused at
    /// registration, never ignored. A selector preference is data, a reorder
    /// or narrowing inside the effective policy, so it is declarative. The
    /// script tier allows the kinds the QuickJS compatibility adapter hosts,
    /// tools and hooks (A45); [`check_contribution`] still refuses a
    /// compaction-class hook there (correction X9). The WASM tier allows no kind until its decision
    /// row exists (RKT-PL-4).
    pub fn allows(self, kind: ContributionKind) -> bool {
        use ContributionKind as K;
        match self {
            Tier::Declarative => matches!(
                kind,
                K::Skill
                    | K::Agent
                    | K::Workflow
                    | K::Command
                    | K::Hook
                    | K::Theme
                    | K::Keymap
                    | K::StatusLineScript
                    | K::Roles
                    | K::Ratings
                    | K::SelectorPreference
            ),
            Tier::Script => matches!(kind, K::Tool | K::Hook),
            Tier::Process => matches!(kind, K::Tool | K::Engine | K::Panel),
            Tier::Wasm => false,
        }
    }
}

/// What a contribution is: the engine-hosted kinds of `hypervibe.extension/1`
/// (A44). An MCP server is not one; `hv-capabilities` hosts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContributionKind {
    /// A skill.
    Skill,
    /// An agent definition.
    Agent,
    /// A workflow.
    Workflow,
    /// A slash alias of an existing command.
    Command,
    /// A hook.
    Hook,
    /// A theme.
    Theme,
    /// A keymap.
    Keymap,
    /// A status line script.
    StatusLineScript,
    /// Roles (narrowing only).
    Roles,
    /// Ratings (narrowing only).
    Ratings,
    /// A tool.
    Tool,
    /// A selector preference.
    SelectorPreference,
    /// A declarative panel.
    Panel,
    /// An engine.
    Engine,
}

impl ContributionKind {
    /// Every kind.
    pub const ALL: [ContributionKind; 14] = [
        ContributionKind::Skill,
        ContributionKind::Agent,
        ContributionKind::Workflow,
        ContributionKind::Command,
        ContributionKind::Hook,
        ContributionKind::Theme,
        ContributionKind::Keymap,
        ContributionKind::StatusLineScript,
        ContributionKind::Roles,
        ContributionKind::Ratings,
        ContributionKind::Tool,
        ContributionKind::SelectorPreference,
        ContributionKind::Panel,
        ContributionKind::Engine,
    ];
}

/// Why a contribution is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ContributionError {
    /// A strategy producer cannot run at the script tier.
    #[error("strategy_tier")]
    StrategyTier,
    /// This engine-hosted kind cannot produce a strategy proposal.
    #[error("strategy_role")]
    StrategyRole,
    /// A strategy tool must declare read.
    #[error("strategy_effect")]
    StrategyEffect,
    /// The tier does not allow the kind.
    #[error("tier {tier:?} does not allow {kind:?}")]
    TierForbids {
        /// The tier.
        tier: Tier,
        /// The kind.
        kind: ContributionKind,
    },
    /// The id is not `<package>/<name>` with lowercase segments.
    #[error("not a namespaced contribution id: {0}")]
    BadId(String),
    /// The digest is not `sha256:` and 64 lowercase hex digits.
    #[error("not a payload digest: {0}")]
    BadDigest(String),
    /// A package-relative path that is absolute, empty or leaves the package.
    #[error("not a package-relative path: {0}")]
    BadPath(String),
    /// The profile agent names a tool outside its contract list.
    #[error("the profile agent may not use {0}")]
    ProfileAgentTool(String),
    /// A role outside the contract value `roles`.
    #[error("unknown role {0}")]
    UnknownRole(String),
    /// A narrowed candidate that the preference does not list.
    #[error("narrowed candidate {0} is not in the preferred order")]
    NarrowOutsideReorder(String),
    /// An ActionId the command registry does not know.
    #[error("unknown action id {0}")]
    UnknownActionId(String),
    /// A slash word that is reserved or not a word.
    #[error("reserved or malformed slash word {0}")]
    ReservedSlash(String),
    /// A roles or ratings contribution that is not narrowing only.
    #[error("{0:?} contributions are narrowing only")]
    NotNarrowing(ContributionKind),
    /// A hook result whose decision and exit code disagree.
    #[error("hook exit code {exit_code} does not match its decision")]
    InconsistentHook {
        /// The exit code.
        exit_code: i32,
    },
    /// A hook outside the compaction hook bounds (correction X9): a
    /// compaction event with another class, the compaction class at another
    /// event, a compaction hook with a matcher, or a blocking post-compaction
    /// hook.
    #[error("a {class:?} hook at {event:?} is outside the compaction hook bounds")]
    CompactionHook {
        /// The event.
        event: HookEvent,
        /// The class.
        class: HookClass,
    },
    /// A hook decision the event does not take: a rewrite or a block at a
    /// compaction event, or a steer anywhere but before a compaction.
    #[error("a hook at {event:?} may not return this decision")]
    HookDecisionRefused {
        /// The event.
        event: HookEvent,
    },
    /// A steer over its budget. A steer is never empty: its instructions
    /// are a [`ShortText`].
    #[error("a steer of {bytes} B is over the {budget} B budget")]
    BadSteer {
        /// The steer's size in bytes.
        bytes: usize,
        /// The budget in bytes.
        budget: usize,
    },
}

fn is_id_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Check a namespaced id, `<package>/<name>`.
fn check_id(id: &str) -> Result<(), ContributionError> {
    match id.split_once('/') {
        Some((package, name)) if is_id_segment(package) && is_id_segment(name) => Ok(()),
        _ => Err(ContributionError::BadId(id.to_owned())),
    }
}

/// Check a package-relative path: not empty, not absolute, no `..`.
fn check_path(path: &str) -> Result<(), ContributionError> {
    let escapes = path.split('/').any(|part| part == "..");
    if path.is_empty() || path.starts_with('/') || escapes {
        Err(ContributionError::BadPath(path.to_owned()))
    } else {
        Ok(())
    }
}

fn check_action(action: &str) -> Result<(), ContributionError> {
    if command::by_id(action).is_some() {
        Ok(())
    } else {
        Err(ContributionError::UnknownActionId(action.to_owned()))
    }
}

/// What every contribution carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionHeader {
    /// `<package>/<name>`, each segment lowercase `[a-z0-9][a-z0-9._-]*`.
    pub id: String,
    /// The contribution's revision.
    pub version: u32,
    /// `sha256:` and the hex digest of the reviewed bytes the registry
    /// recorded.
    pub digest: String,
    /// The tier it runs at.
    pub tier: Tier,
    /// Optional proposal role. It grants no owner authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<StrategyRole>,
}

impl ContributionHeader {
    /// Check the id and the digest.
    pub fn check(&self) -> Result<(), ContributionError> {
        check_id(&self.id)?;
        if is_payload_digest(&self.digest) {
            Ok(())
        } else {
            Err(ContributionError::BadDigest(self.digest.clone()))
        }
    }

    /// The reference a hook input carries.
    pub fn reference(&self) -> ContributionRef {
        ContributionRef {
            id: self.id.clone(),
            version: self.version,
        }
    }
}

/// A reference to one contribution revision.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributionRef {
    /// The contribution id.
    pub id: String,
    /// Its revision.
    pub version: u32,
}

/// A contributed tool: a descriptor like any built-in one. A tool that
/// brings no descriptor takes [`ToolDescriptor::conservative`] (PRD
/// RKT-TL-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolContribution {
    /// The header.
    pub header: ContributionHeader,
    /// The tool's descriptor.
    pub descriptor: ToolDescriptor,
}

/// Where a command contribution is visible. A flag applies only to the
/// channel it names (PRD RKT-PL-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationChannel {
    /// The command line.
    Cli,
    /// The terminal's command list.
    TuiCommandList,
    /// The palette.
    Palette,
    /// The model's tool list.
    ModelToolList,
}

/// A slash word that aliases one existing ActionId
/// (`docs/architecture/authority-and-commands.md`: "Register explicit aliases
/// to one ActionId and reserve core namespaces"). A package cannot add an
/// ActionId.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandContribution {
    /// The header.
    pub header: ContributionHeader,
    /// The slash word, without `/`.
    pub slash: String,
    /// The registered ActionId it aliases.
    pub action: String,
    /// Where it is visible.
    pub visibility: Vec<InvocationChannel>,
}

impl CommandContribution {
    /// Check the slash word and the ActionId.
    pub fn check(&self) -> Result<(), ContributionError> {
        let word = self
            .slash
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase())
            && self
                .slash
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !word || RESERVED_SLASH_WORDS.contains(&self.slash.as_str()) {
            return Err(ContributionError::ReservedSlash(self.slash.clone()));
        }
        check_action(&self.action)
    }
}

/// When a hook runs, as a manifest word (PRD section 5B.13).
///
/// The engine's one hook event enum is `ports::hooks::HookEvent` (Rocket!'s
/// ruling). These words are aliases that decode to it through
/// [`HookEvent::port_event`], the one alias table. The wire words are kept,
/// so existing manifests still parse. The two compaction events take only
/// [`HookClass::Compaction`] (correction X9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    /// Before a tool call: the port's `pre_tool_use`.
    PreTool,
    /// After a tool call: the port's `post_tool_use`.
    PostTool,
    /// At a turn boundary, when the model ends a turn: the port's `stop`.
    Turn,
    /// At a session boundary. The port has no session event, so no hook runs
    /// for this word ([`PortEvent::Unmapped`]).
    Session,
    /// Before a compaction's summary call, once the pre-compaction branch is
    /// journaled (PRD RKT-CM-3). A hook may steer the summary. Its input
    /// carries only references and counts: the pre-compaction branch's head
    /// record id, item counts by kind, byte totals, the compaction reason
    /// (rocket.app/1 `CompactionReason`: `threshold`, `manual`, or
    /// `context_limit`) and the pinned constraints' ids. It
    /// never carries span or summary bytes (L17). The port's
    /// `pre_compaction`.
    PreCompaction,
    /// After the validated summary is swapped in (PRD RKT-CM-3). A hook
    /// observes only. Its input carries references and counts, as at
    /// [`HookEvent::PreCompaction`]. The port's `post_compaction`.
    PostCompaction,
    /// On a notification. The port has no notification event, so no hook
    /// runs for this word ([`PortEvent::Unmapped`]).
    Notification,
}

impl HookEvent {
    /// Every event.
    pub const ALL: [HookEvent; 7] = [
        HookEvent::PreTool,
        HookEvent::PostTool,
        HookEvent::Turn,
        HookEvent::Session,
        HookEvent::PreCompaction,
        HookEvent::PostCompaction,
        HookEvent::Notification,
    ];

    /// Whether the event is one of the two compaction events.
    pub fn is_compaction(self) -> bool {
        matches!(self, HookEvent::PreCompaction | HookEvent::PostCompaction)
    }

    /// The hook port event this manifest word decodes to: the one definition
    /// of the alias table. Each word decodes to exactly one outcome, and
    /// `tests/contribution.rs` pins the table.
    pub fn port_event(self) -> PortEvent {
        match self {
            HookEvent::PreTool => PortEvent::Event(PortHookEvent::PreToolUse),
            HookEvent::PostTool => PortEvent::Event(PortHookEvent::PostToolUse),
            HookEvent::Turn => PortEvent::Event(PortHookEvent::Stop),
            HookEvent::PreCompaction => PortEvent::Event(PortHookEvent::PreCompaction),
            HookEvent::PostCompaction => PortEvent::Event(PortHookEvent::PostCompaction),
            HookEvent::Session | HookEvent::Notification => PortEvent::Unmapped,
        }
    }
}

/// What a manifest hook word decodes to on the engine's hook port
/// ([`HookEvent::port_event`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortEvent {
    /// The port event the word decodes to.
    Event(PortHookEvent),
    /// A pending port event: a word whose port event the hook port has not
    /// added yet. No word decodes to it since Rocket!'s compaction hook point
    /// added the port's compaction events (RKT-CM-3, correction X9).
    Pending,
    /// No port event, and none pending, so the engine runs no hook for the
    /// word. The word stays so that a manifest naming it still parses, until
    /// Rocket! rules whether the port gains the event or the word is retired.
    Unmapped,
}

/// The port events no manifest word decodes to: engine-only. A package's
/// hook contribution never runs at them. `user_prompt_submit` is engine-only
/// so that no package hook reads a person's prompt before it commits.
pub const ENGINE_ONLY_PORT_EVENTS: &[PortHookEvent] = &[PortHookEvent::UserPromptSubmit];

/// A hook's class. Security, privacy and advisory are the contract value
/// `hooks.classes` (PRD RKT-SF-1): security and privacy hooks fail closed;
/// advisory hooks may warn and continue. Compaction is the class correction
/// X9 adds for the two compaction events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookClass {
    /// Fails closed.
    Security,
    /// Fails closed.
    Privacy,
    /// May warn and continue.
    Advisory,
    /// Runs at the compaction events and only there. It fails open: an
    /// error, a timeout or no answer contributes nothing, and compaction goes
    /// on. It never blocks compaction.
    Compaction,
}

impl HookClass {
    /// Every class.
    pub const ALL: [HookClass; 4] = [
        HookClass::Security,
        HookClass::Privacy,
        HookClass::Advisory,
        HookClass::Compaction,
    ];

    /// Whether an error, a timeout or no answer blocks.
    pub fn fails_closed(self) -> bool {
        matches!(self, HookClass::Security | HookClass::Privacy)
    }
}

/// A contributed hook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookContribution {
    /// The header.
    pub header: ContributionHeader,
    /// When it runs.
    pub event: HookEvent,
    /// Its class.
    pub class: HookClass,
    /// Which tool calls it matches; `None` matches all. A compaction hook
    /// has none.
    pub matcher: Option<String>,
    /// Its time limit in milliseconds; `None` takes the hook owner's
    /// setting.
    pub timeout_ms: Option<u64>,
    /// Whether the call waits for it. Nothing waits for a post-compaction
    /// hook.
    pub blocking: bool,
}

impl HookContribution {
    /// Whether a hook keeps the compaction hook bounds (correction X9),
    /// given its event, its class, whether it has a matcher and whether the
    /// call waits for it. A compaction event takes the compaction class, and
    /// that class runs at no other event. A compaction hook matches no tool
    /// call, so it has no matcher, by design: it decides from the compaction
    /// reason in its input. Nothing waits for a post-compaction hook,
    /// because the summary is already in place. `hv-extension-sdk` checks a
    /// manifest's hooks with this function, so the rule is stated once.
    pub fn compaction_bounds_hold(
        event: HookEvent,
        class: HookClass,
        matcher: bool,
        blocking: bool,
    ) -> bool {
        let compaction = event.is_compaction();
        compaction == (class == HookClass::Compaction)
            && !(compaction && matcher)
            && !(event == HookEvent::PostCompaction && blocking)
    }

    /// Check the compaction hook bounds
    /// ([`HookContribution::compaction_bounds_hold`]).
    pub fn check(&self) -> Result<(), ContributionError> {
        let matcher = self.matcher.is_some();
        if Self::compaction_bounds_hold(self.event, self.class, matcher, self.blocking) {
            Ok(())
        } else {
            Err(ContributionError::CompactionHook {
                event: self.event,
                class: self.class,
            })
        }
    }
}

/// What a hook is given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookInput {
    /// The event.
    pub event: HookEvent,
    /// The hook being run.
    pub contribution: ContributionRef,
    /// The thread, as text.
    pub thread: String,
    /// The turn, as text.
    pub turn: String,
    /// The thread revision.
    pub revision: u64,
    /// The engine generation.
    pub generation: Generation,
    /// The Claude hook JSON contract body, opaque here.
    pub payload: String,
}

/// A hook's decision. A rewrite re-enters policy with the rewritten
/// arguments (decision A11; PRD RKT-SF-1: "re-evaluate effective arguments
/// after hooks"). An allow is advisory until policy and the host's checks
/// pass, and competing decisions resolve deny first. A steer is a proposal
/// too: the engine adds it to the summary request only inside the budget,
/// and journals what it did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum HookDecision {
    /// Go on.
    Continue,
    /// Go on with these arguments, after policy decides again.
    Rewrite {
        /// The rewritten arguments.
        arguments: String,
    },
    /// Stop the call.
    Block {
        /// Why, for a person.
        reason: String,
    },
    /// Add these instructions to the compaction's summary request, as
    /// `/compact [instructions]` does (PRD RKT-CM-3). Only at
    /// [`HookEvent::PreCompaction`]. They steer what the summary keeps; they
    /// are never the summary, and the summary is still validated against the
    /// pinned constraints before it is swapped in. There is no veto: a
    /// privacy hook expresses itself as a steer, and an unmet constraint
    /// fails the compaction, not the hook (correction X9).
    Steer {
        /// The instructions: non-empty text of at most
        /// [`crate::ident::TEXT_MAX_BYTES`], the ceiling of
        /// [`STEER_BYTES_SETTING`]. [`HookResult::check_at`] applies the
        /// registered budget.
        instructions: ShortText,
    },
}

impl HookDecision {
    /// Whether a hook at `event` may return this decision. A compaction hook
    /// goes on or, before the summary call, steers. It never rewrites or
    /// blocks, so a package cannot stop compaction, and only a
    /// pre-compaction hook steers.
    pub fn allowed_at(&self, event: HookEvent) -> bool {
        match self {
            HookDecision::Continue => true,
            HookDecision::Steer { .. } => event == HookEvent::PreCompaction,
            HookDecision::Rewrite { .. } | HookDecision::Block { .. } => !event.is_compaction(),
        }
    }
}

/// What a hook returned: a decision, never an effect. A block is exactly
/// exit code [`HOOK_BLOCK_EXIT_CODE`]; a result whose decision and exit code
/// disagree does not decode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawHookResult", into = "RawHookResult")]
pub struct HookResult {
    decision: HookDecision,
    exit_code: i32,
}

/// The wire form of a [`HookResult`], before the decision and the exit code
/// are checked against each other.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawHookResult {
    decision: HookDecision,
    exit_code: i32,
}

impl HookResult {
    /// A result, refused when the decision and the exit code disagree.
    pub fn new(decision: HookDecision, exit_code: i32) -> Result<HookResult, ContributionError> {
        let blocks = matches!(decision, HookDecision::Block { .. });
        if blocks == (exit_code == HOOK_BLOCK_EXIT_CODE) {
            Ok(HookResult {
                decision,
                exit_code,
            })
        } else {
            Err(ContributionError::InconsistentHook { exit_code })
        }
    }

    /// The decision.
    pub fn decision(&self) -> &HookDecision {
        &self.decision
    }

    /// The exit code.
    pub fn exit_code(&self) -> i32 {
        self.exit_code
    }

    /// Check the result against the event it answers and the steer budget
    /// in bytes. The budget is what remains of [`STEER_BYTES_SETTING`] for
    /// this compaction once the steers before this one, in contribution id
    /// order, are taken: a registered setting (decision A33; one-bus section
    /// 5), never a constant. A refused result contributes nothing: a steer
    /// that does not fit is dropped whole, never truncated, and the engine
    /// journals the drop on the compaction record and goes on.
    pub fn check_at(&self, event: HookEvent, steer_budget: usize) -> Result<(), ContributionError> {
        if !self.decision.allowed_at(event) {
            return Err(ContributionError::HookDecisionRefused { event });
        }
        if let HookDecision::Steer { instructions } = &self.decision {
            let bytes = instructions.as_str().len();
            if bytes > steer_budget {
                return Err(ContributionError::BadSteer {
                    bytes,
                    budget: steer_budget,
                });
            }
        }
        Ok(())
    }
}

impl TryFrom<RawHookResult> for HookResult {
    type Error = ContributionError;

    fn try_from(raw: RawHookResult) -> Result<Self, ContributionError> {
        HookResult::new(raw.decision, raw.exit_code)
    }
}

impl From<HookResult> for RawHookResult {
    fn from(result: HookResult) -> RawHookResult {
        RawHookResult {
            decision: result.decision,
            exit_code: result.exit_code,
        }
    }
}

/// A permission rule's decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDecision {
    /// Allow.
    Allow,
    /// Ask a person.
    Ask,
    /// Deny.
    Deny,
}

/// A `Tool(specifier)` permission rule (PRD RKT-SF-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionRule {
    /// The tool.
    pub tool: String,
    /// The specifier the request is matched with.
    pub specifier: String,
    /// The decision.
    pub decision: RuleDecision,
}

/// An agent definition (PRD RKT-CF-6). Model and effort are preferences
/// inside the allowed set; tools and permissions only tighten. It names
/// actions, never MCP servers: its MCP subset is the `external.mcp` ActionIds
/// in its tools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDefinition {
    /// The agent's name.
    pub name: String,
    /// Its role (contract value `roles`).
    pub role: String,
    /// A preferred model, inside the allowed set.
    pub model: Option<ModelRef>,
    /// A preferred effort, inside the allowed set.
    pub effort: Option<String>,
    /// The tools it may use, by name: narrowing only. A per-agent MCP subset
    /// (PRD RKT-CF-6) is the `external.mcp` ActionIds listed here.
    /// `hv-capabilities` hosts MCP servers (A44) and resolves which hosted
    /// contribution serves each action, so the definition names no server.
    pub tools: Vec<String>,
    /// Its permission rules: tightening only.
    pub permissions: Vec<PermissionRule>,
    /// Its instructions.
    pub prompt: String,
}

impl AgentDefinition {
    /// Check the role, and that the profile agent keeps to its tool list
    /// (PRD RKT-CF-7).
    pub fn check(&self) -> Result<(), ContributionError> {
        if !ROLES.contains(&self.role.as_str()) {
            return Err(ContributionError::UnknownRole(self.role.clone()));
        }
        if self.name == PROFILE_AGENT
            && let Some(tool) = self
                .tools
                .iter()
                .find(|tool| !PROFILE_AGENT_TOOLS.contains(&tool.as_str()))
        {
            return Err(ContributionError::ProfileAgentTool(tool.clone()));
        }
        Ok(())
    }
}

/// The built-in profile agent (PRD RKT-CF-7).
pub struct ProfileAgent;

impl ProfileAgent {
    /// The request class of every profile agent call.
    pub const REQUEST_CLASS: RequestClass = RequestClass::Profile;

    /// The built-in definition: role `research`, the contract tool list and
    /// no permissions of its own. It never gains file, shell, network or
    /// `external.mcp` tools.
    pub fn definition() -> AgentDefinition {
        AgentDefinition {
            name: PROFILE_AGENT.to_owned(),
            role: "research".to_owned(),
            model: None,
            effort: None,
            tools: PROFILE_AGENT_TOOLS
                .iter()
                .map(|tool| (*tool).to_owned())
                .collect(),
            permissions: Vec::new(),
            prompt: "Change configuration through the config tools only.".to_owned(),
        }
    }
}

/// A contributed agent definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentContribution {
    /// The header.
    pub header: ContributionHeader,
    /// The definition.
    pub definition: AgentDefinition,
}

/// A selector preference (PRD RKT-PL-2): declarative data (A45). It may
/// reorder or narrow candidates inside the effective policy. It cannot add a
/// candidate, relax a gate or floor, raise a ceiling, change the adoption
/// mode, grant spend or call a model: it has no field for any of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorPreference {
    /// The header.
    pub header: ContributionHeader,
    /// Candidate ids, in preferred order.
    pub reorder: Vec<String>,
    /// The candidates to keep; each must be in `reorder`.
    pub narrow_to: Option<Vec<String>>,
}

impl SelectorPreference {
    /// Check that every narrowed candidate is in the preferred order.
    pub fn check(&self) -> Result<(), ContributionError> {
        match self
            .narrow_to
            .iter()
            .flatten()
            .find(|candidate| !self.reorder.contains(*candidate))
        {
            Some(candidate) => Err(ContributionError::NarrowOutsideReorder(candidate.clone())),
            None => Ok(()),
        }
    }
}

/// A declarative panel the terminal renders, so a plugin cannot break the
/// frame budget (PRD section 5B.13, RKT-PL-3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelContribution {
    /// The header.
    pub header: ContributionHeader,
    /// The panel's name.
    pub name: String,
    /// The declarative panel document's schema id, `name/version`.
    pub schema: String,
    /// The existing ActionIds the panel offers.
    pub actions: Vec<String>,
    /// The panel document's byte bound.
    pub max_bytes: u64,
}

impl PanelContribution {
    /// Check the schema id and the ActionIds.
    pub fn check(&self) -> Result<(), ContributionError> {
        let schema = self
            .schema
            .split_once('/')
            .is_some_and(|(name, version)| !name.is_empty() && !version.is_empty());
        if !schema {
            return Err(ContributionError::BadId(self.schema.clone()));
        }
        self.actions
            .iter()
            .try_for_each(|action| check_action(action.as_str()))
    }
}

/// How a contributed engine is driven (PRD section 5B.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKindContribution {
    /// A native engine over `rocket.app/1`.
    Native,
    /// A compatibility child. It never masquerades (PRD RKT-LN-11) and
    /// gets exactly its pool's attachment (PRD RKT-SF-2).
    CompatChild,
    /// An ACP agent.
    Acp,
}

/// A contributed engine, driven through the protocol it names. It has no
/// credential, endpoint or header field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineContribution {
    /// The header.
    pub header: ContributionHeader,
    /// The engine's name.
    pub name: String,
    /// `rocket.app/1` or another registered conversation protocol id.
    pub protocol: String,
    /// How it is driven.
    pub kind: EngineKindContribution,
}

/// A declarative file contribution: data at a package-relative path (PRD
/// RKT-PL-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileContribution {
    /// The header.
    pub header: ContributionHeader,
    /// The package-relative path.
    pub path: String,
}

/// Roles or ratings from a repository or plugin location: narrowing input
/// only (PRD RKT-CF-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrowingContribution {
    /// The header.
    pub header: ContributionHeader,
    /// The package-relative path.
    pub path: String,
    /// Always `true`; [`check_contribution`] refuses `false`.
    pub narrowing_only: bool,
}

/// Any contribution.
///
/// A contribution is checked once and stored, so the size of the largest
/// variant is not worth an allocation per contribution.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Contribution {
    /// A skill.
    Skill(FileContribution),
    /// An agent.
    Agent(AgentContribution),
    /// A workflow.
    Workflow(FileContribution),
    /// A slash alias.
    Command(CommandContribution),
    /// A hook.
    Hook(HookContribution),
    /// A theme.
    Theme(FileContribution),
    /// A keymap.
    Keymap(FileContribution),
    /// A status line script.
    StatusLineScript(FileContribution),
    /// Roles.
    Roles(NarrowingContribution),
    /// Ratings.
    Ratings(NarrowingContribution),
    /// A tool.
    Tool(ToolContribution),
    /// A selector preference.
    SelectorPreference(SelectorPreference),
    /// A panel.
    Panel(PanelContribution),
    /// An engine.
    Engine(EngineContribution),
}

impl Contribution {
    /// The contribution's kind.
    pub fn kind(&self) -> ContributionKind {
        match self {
            Contribution::Skill(_) => ContributionKind::Skill,
            Contribution::Agent(_) => ContributionKind::Agent,
            Contribution::Workflow(_) => ContributionKind::Workflow,
            Contribution::Command(_) => ContributionKind::Command,
            Contribution::Hook(_) => ContributionKind::Hook,
            Contribution::Theme(_) => ContributionKind::Theme,
            Contribution::Keymap(_) => ContributionKind::Keymap,
            Contribution::StatusLineScript(_) => ContributionKind::StatusLineScript,
            Contribution::Roles(_) => ContributionKind::Roles,
            Contribution::Ratings(_) => ContributionKind::Ratings,
            Contribution::Tool(_) => ContributionKind::Tool,
            Contribution::SelectorPreference(_) => ContributionKind::SelectorPreference,
            Contribution::Panel(_) => ContributionKind::Panel,
            Contribution::Engine(_) => ContributionKind::Engine,
        }
    }

    /// The contribution's header.
    pub fn header(&self) -> &ContributionHeader {
        match self {
            Contribution::Skill(c)
            | Contribution::Workflow(c)
            | Contribution::Theme(c)
            | Contribution::Keymap(c)
            | Contribution::StatusLineScript(c) => &c.header,
            Contribution::Agent(c) => &c.header,
            Contribution::Command(c) => &c.header,
            Contribution::Hook(c) => &c.header,
            Contribution::Roles(c) | Contribution::Ratings(c) => &c.header,
            Contribution::Tool(c) => &c.header,
            Contribution::SelectorPreference(c) => &c.header,
            Contribution::Panel(c) => &c.header,
            Contribution::Engine(c) => &c.header,
        }
    }
}

/// Check a contribution: its header, the tier table, and the structural
/// rules of its kind.
pub fn check_contribution(contribution: &Contribution) -> Result<(), ContributionError> {
    let header = contribution.header();
    header.check()?;
    let kind = contribution.kind();
    if header.strategy.is_some() {
        if header.tier == Tier::Script {
            return Err(ContributionError::StrategyTier);
        }
        if !matches!(kind, ContributionKind::Tool | ContributionKind::Workflow) {
            return Err(ContributionError::StrategyRole);
        }
        if let Contribution::Tool(tool) = contribution
            && tool.descriptor.effect_class != crate::ports::capability::EffectClass::PureRead
        {
            return Err(ContributionError::StrategyEffect);
        }
    }
    if !header.tier.allows(kind) {
        return Err(ContributionError::TierForbids {
            tier: header.tier,
            kind,
        });
    }
    // The script tier hosts the compatibility adapter's own hook classes,
    // never the native compaction class (correction X9): foreign script does
    // not steer a compaction until a hooks profile qualifies it with its own
    // decision row.
    if let Contribution::Hook(hook) = contribution
        && header.tier == Tier::Script
        && hook.class == HookClass::Compaction
    {
        return Err(ContributionError::TierForbids {
            tier: header.tier,
            kind,
        });
    }
    match contribution {
        Contribution::Skill(c)
        | Contribution::Workflow(c)
        | Contribution::Theme(c)
        | Contribution::Keymap(c)
        | Contribution::StatusLineScript(c) => check_path(&c.path),
        Contribution::Agent(c) => c.definition.check(),
        Contribution::Command(c) => c.check(),
        Contribution::Hook(c) => c.check(),
        Contribution::Tool(_) | Contribution::Engine(_) => Ok(()),
        Contribution::Roles(c) | Contribution::Ratings(c) => {
            check_path(&c.path)?;
            if c.narrowing_only {
                Ok(())
            } else {
                Err(ContributionError::NotNarrowing(kind))
            }
        }
        Contribution::SelectorPreference(c) => c.check(),
        Contribution::Panel(c) => c.check(),
    }
}
