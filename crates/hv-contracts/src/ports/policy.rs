//! The policy port: admit one tool request over a supplied policy snapshot
//! (PRD RKT-SF-1; decision A11; SPEC-TOOLS section 5.1).
//!
//! The engine asks this narrow port before every tool call and asks again
//! immediately before it dispatches the call to Work, because governance is
//! central but enforcement stays with the effect owner, which rechecks
//! current scope and preconditions on every dispatch (decision A11). The
//! port decides; it owns no rule store the engine could read around it.
//! The snapshot carries everything a decision reads: the rules after layer
//! composition, the protected floor, the roots, trust, the mode cap, the
//! session's grants, the auto-mode counters and the program and pattern
//! lists the command parser needs. The composition root assembles it from
//! the settings; the engine adds only the session's grants. The rule
//! grammar, mode ordering and matching belong to `hv-policy`, which
//! implements [`PolicyPort`] and is not in this cut.

use serde::{Deserialize, Serialize};

use crate::model::{GrantScope, RiskFlag, ToolReach, WireEnum, wire_enum};
use crate::ports::capability::{DescriptorRef, EffectClass};
use crate::ports::hooks::HookClass;
use crate::ports::inference::Provenance;
use crate::ports::work::ApprovalRef;
use crate::tools::footprint::RequestFootprint;

/// A permission mode: the values of the setting `policy.permission_mode`
/// (PRD RKT-SF-1; settings registry at bw-tools `3f5742997d`), spelled
/// exactly as the registry lists them.
///
/// The variants follow the registry's `values` list, which is not its
/// restrictiveness order, so the type has no `Ord`: compare modes by
/// [`PermissionMode::rank`] only.
///
/// ```
/// use hv_contracts::model::WireEnum;
/// use hv_contracts::ports::policy::PermissionMode;
///
/// for mode in PermissionMode::ALL {
///     let json = serde_json::to_string(mode).unwrap();
///     assert_eq!(json, format!("\"{}\"", mode.wire()));
///     assert_eq!(serde_json::from_str::<PermissionMode>(&json).unwrap(), *mode);
/// }
/// assert_eq!(PermissionMode::AcceptEdits.wire(), "acceptEdits");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PermissionMode {
    /// Ask for anything a rule does not allow.
    #[serde(rename = "default")]
    Default,
    /// Allow file edits without asking.
    #[serde(rename = "acceptEdits")]
    AcceptEdits,
    /// Read and plan only.
    #[serde(rename = "plan")]
    Plan,
    /// A classifier answers prompts.
    #[serde(rename = "auto")]
    Auto,
    /// Turn every prompt into a denial.
    #[serde(rename = "dontAsk")]
    DontAsk,
    /// Allow everything a protected floor does not refuse.
    #[serde(rename = "bypassPermissions")]
    BypassPermissions,
}

impl WireEnum for PermissionMode {
    const ALL: &'static [Self] = &[
        PermissionMode::Default,
        PermissionMode::AcceptEdits,
        PermissionMode::Plan,
        PermissionMode::Auto,
        PermissionMode::DontAsk,
        PermissionMode::BypassPermissions,
    ];

    fn wire(self) -> &'static str {
        match self {
            PermissionMode::Default => "default",
            PermissionMode::AcceptEdits => "acceptEdits",
            PermissionMode::Plan => "plan",
            PermissionMode::Auto => "auto",
            PermissionMode::DontAsk => "dontAsk",
            PermissionMode::BypassPermissions => "bypassPermissions",
        }
    }
}

impl PermissionMode {
    /// The mode's place in the registry's restrictiveness order, most
    /// restrictive first: `policy.permission_mode.order` at bw-tools
    /// `3f5742997d` is `plan`, `dontAsk`, `default`, `acceptEdits`, `auto`,
    /// `bypassPermissions`. `dontAsk` turns prompts into denials, so it
    /// ranks below `default`. The effective mode is the requested mode or
    /// [`PolicySnapshot::mode_cap`], whichever ranks lower; this is the one
    /// source of that order.
    pub fn rank(self) -> u8 {
        match self {
            PermissionMode::Plan => 0,
            PermissionMode::DontAsk => 1,
            PermissionMode::Default => 2,
            PermissionMode::AcceptEdits => 3,
            PermissionMode::Auto => 4,
            PermissionMode::BypassPermissions => 5,
        }
    }
}

/// The policy state a decision reads. The caller supplies it; the port never
/// fetches one. Every member after `revision` defaults, so a snapshot written
/// before them still decodes, and an empty list adds nothing: no rule, no
/// grant, no program or pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySnapshot {
    /// The requested permission mode (setting `policy.permission_mode`).
    pub mode: PermissionMode,
    /// The snapshot's revision. A change re-enters every pending decision.
    pub revision: u64,
    /// The rules in precedence order after layer composition (setting
    /// `policy.rules`); each keeps the layer that set it.
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// The protected floor: the shipped entries plus layer additions
    /// (setting `policy.protected_paths`). Layers add; none removes.
    #[serde(default)]
    pub protected_paths: Vec<ProtectedPath>,
    /// The workspace root paths are judged against, canonical and absolute.
    #[serde(default)]
    pub workspace_root: Option<String>,
    /// `$HYPER_HOME`, for `$HYPER_HOME` entries of the floor. A parameter,
    /// never read from the environment here.
    #[serde(default)]
    pub hyper_home: Option<String>,
    /// The user's home, for `~` entries of the floor. A parameter.
    #[serde(default)]
    pub user_home: Option<String>,
    /// Whether the host trusts the workspace. A snapshot that does not say
    /// is untrusted.
    #[serde(default = "untrusted")]
    pub trust: WorkspaceTrust,
    /// The most permissive mode the trusted layers allow; `None` is no cap
    /// beyond the floor. A requested mode that ranks above the cap is held
    /// to the cap, by [`PermissionMode::rank`], never by variant order.
    #[serde(default)]
    pub mode_cap: Option<PermissionMode>,
    /// The session's grants from `allow_always`, which the engine adds
    /// (SPEC-TOOLS decision D-T4): every one, expired or not. The engine
    /// never pre-filters them; policy judges each expiry against
    /// [`ToolRequest::now_unix_ms`] and records an expired grant as
    /// [`DecisionSource::GrantExpired`], so every expiry decision is
    /// visible in the admission.
    #[serde(default)]
    pub grants: Vec<SessionGrant>,
    /// Auto mode's switch, fallback limits and counters.
    #[serde(default)]
    pub auto: AutoState,
    /// Programs that reach the network (proposed setting
    /// `policy.network_programs`).
    #[serde(default)]
    pub network_programs: Vec<String>,
    /// Programs that write files (proposed setting `policy.write_programs`).
    #[serde(default)]
    pub write_programs: Vec<String>,
    /// Destructive commands as `program argv-glob` entries (proposed
    /// setting `policy.destructive_patterns`).
    #[serde(default)]
    pub destructive_patterns: Vec<String>,
    /// Programs that run a downloaded script when one is piped into them
    /// (proposed setting `policy.shell_interpreters`).
    #[serde(default)]
    pub shell_interpreters: Vec<String>,
    /// Programs that run the next word as the command (`sudo`, `env`,
    /// `nohup` and the like; proposed setting `policy.command_wrappers`).
    #[serde(default)]
    pub command_wrappers: Vec<String>,
    /// Commands the parser cannot account for, as `program argv-glob`
    /// entries (`eval`, an interpreter with inline code; proposed setting
    /// `policy.opaque_patterns`).
    #[serde(default)]
    pub opaque_patterns: Vec<String>,
}

impl PolicySnapshot {
    /// A snapshot of `mode` at `revision` with nothing else: no rule, an
    /// empty floor, no roots, untrusted, no cap, no grant, auto off and no
    /// program or pattern lists.
    pub fn new(mode: PermissionMode, revision: u64) -> PolicySnapshot {
        PolicySnapshot {
            mode,
            revision,
            rules: Vec::new(),
            protected_paths: Vec::new(),
            workspace_root: None,
            hyper_home: None,
            user_home: None,
            trust: WorkspaceTrust::Untrusted,
            mode_cap: None,
            grants: Vec::new(),
            auto: AutoState::default(),
            network_programs: Vec::new(),
            write_programs: Vec::new(),
            destructive_patterns: Vec::new(),
            shell_interpreters: Vec::new(),
            command_wrappers: Vec::new(),
            opaque_patterns: Vec::new(),
        }
    }

    /// This snapshot with `grants` as the session's grants, at the same
    /// revision.
    pub fn with_grants(&self, grants: &[SessionGrant]) -> PolicySnapshot {
        PolicySnapshot {
            grants: grants.to_vec(),
            ..self.clone()
        }
    }
}

wire_enum! {
    /// A settings layer: the contract value `layers` of the Rocket!
    /// settings registry (PRD RKT-CF-1; bw-tools `3f5742997d`), spelled
    /// exactly as listed, broadest first.
    pub enum Layer {
        /// What the product ships.
        Shipped = "shipped",
        /// The organization.
        Org = "org",
        /// The board.
        Board = "board",
        /// The workspace.
        Workspace = "workspace",
        /// The user.
        User = "user",
        /// The device.
        Device = "device",
        /// The repository.
        Repository = "repository",
        /// The workflow.
        Workflow = "workflow",
        /// A plugin.
        Plugin = "plugin",
        /// The run.
        Run = "run",
        /// A child agent.
        Child = "child",
    }
}

wire_enum! {
    /// What a rule does when it matches (setting `policy.rules`: allow,
    /// ask and deny; deny wins).
    pub enum RuleEffect {
        /// Run the call.
        Allow = "allow",
        /// Ask a person first.
        Ask = "ask",
        /// Refuse the call.
        Deny = "deny",
    }
}

wire_enum! {
    /// Whether the host trusts the workspace (SPEC-TOOLS section 6.3). The
    /// host decides; policy never infers it.
    pub enum WorkspaceTrust {
        /// The layers apply as resolved.
        Trusted = "trusted",
        /// Repository, workflow and plugin layers may only narrow.
        Untrusted = "untrusted",
    }
}

/// One `Tool(specifier)` rule after layer composition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The tool name, `*`, or `mcp.<server>.*`.
    pub tool: String,
    /// The specifier; `None` matches every call of the tool.
    pub specifier: Option<String>,
    /// What the rule does.
    pub effect: RuleEffect,
    /// The layer that set it.
    pub layer: Layer,
    /// The rule's id, which a decision names.
    pub id: String,
}

/// One entry of the protected floor. Every entry refuses writes; a
/// read-protected entry refuses reads as well, as the executor's path guard
/// does for its `read_protected` entries (`hv_node_runtime::tools::guard`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedPath {
    /// The path pattern, which may start with `~` or `$HYPER_HOME`.
    pub pattern: String,
    /// The layer that added it.
    pub layer: Layer,
    /// Whether the entry refuses reads as well as writes. An entry that
    /// does not say refuses writes only (DECISIONS "E1 policy gaps from
    /// Reactor's hv-policy draft (#189)", item 1).
    #[serde(default)]
    pub read_protected: bool,
}

/// A grant a person made in this session with `allow_always` (SPEC-TOOLS
/// decisions D-T4 and D-T8). Its reviewable scope ceiling is its tool, its
/// specifier and its expiry (`docs/architecture/verified-workspace-changes.md`,
/// "Exact review and execution binding"): it covers calls of `tool` that
/// `specifier` matches until `expires_at_unix_ms`, and it is never an
/// unbounded replay of a one-time approval. It never widens past the
/// protected floor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SessionGrantWire")]
pub struct SessionGrant {
    /// The tool.
    pub tool: String,
    /// The specifier of the approved call; `None` covers every call of the
    /// tool.
    pub specifier: Option<String>,
    /// When it was granted, milliseconds since the Unix epoch.
    pub granted_at_unix_ms: u64,
    /// When it stops covering calls, milliseconds since the Unix epoch.
    /// Required: a grant with no expiry would be an unbounded replay.
    pub expires_at_unix_ms: u64,
    /// The request whose answer granted it.
    pub request: String,
    /// The surface that answered, as the host asserted it.
    #[serde(default)]
    pub answered_via: Option<String>,
    /// The grant's scope (VIBE-3724): written only by the engine's admission.
    /// Absent derives today's meaning from the specifier (present: the exact
    /// request; absent: the whole tool), so every stored grant keeps its
    /// meaning; decode refuses `request` with no specifier, and `tool` or
    /// `all_tools_but_shell` with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<GrantScope>,
}

/// The wire form of a [`SessionGrant`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionGrantWire {
    tool: String,
    specifier: Option<String>,
    granted_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    request: String,
    #[serde(default)]
    answered_via: Option<String>,
    #[serde(default)]
    scope: Option<GrantScope>,
}

impl TryFrom<SessionGrantWire> for SessionGrant {
    type Error = &'static str;

    fn try_from(wire: SessionGrantWire) -> Result<SessionGrant, &'static str> {
        match (wire.scope, wire.specifier.is_some()) {
            (Some(GrantScope::Request), false) => {
                return Err("a request-scoped grant names its specifier");
            }
            (Some(GrantScope::Tool | GrantScope::AllToolsButShell), true) => {
                return Err("a tool-wide or all-tools grant names no specifier");
            }
            _ => {}
        }
        Ok(SessionGrant {
            tool: wire.tool,
            specifier: wire.specifier,
            granted_at_unix_ms: wire.granted_at_unix_ms,
            expires_at_unix_ms: wire.expires_at_unix_ms,
            request: wire.request,
            answered_via: wire.answered_via,
            scope: wire.scope,
        })
    }
}

impl SessionGrant {
    /// Whether the grant still covers calls at `now_unix_ms`: before its
    /// expiry, never at or after it. Policy asks this with the request's
    /// [`ToolRequest::now_unix_ms`]; a grant that matches but is not current
    /// is [`DecisionSource::GrantExpired`], never silently dropped.
    pub fn is_current(&self, now_unix_ms: u64) -> bool {
        now_unix_ms < self.expires_at_unix_ms
    }
}

/// Auto mode's switch, fallback limits and counters (settings
/// `policy.auto.enabled`, `policy.auto.fallback_after_consecutive_blocks`
/// and `policy.auto.fallback_after_total_blocks`). The engine keeps the
/// counters and hands them back in each snapshot. The default is off, and
/// zero limits fall back at once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoState {
    /// Whether auto mode may allow workspace effects.
    pub enabled: bool,
    /// Blocks in a row so far.
    pub consecutive_blocks: u32,
    /// Blocks in the session so far.
    pub total_blocks: u32,
    /// Whether auto mode fell back to asking.
    pub fallen_back: bool,
    /// Fall back after this many blocks in a row.
    #[serde(default)]
    pub fallback_after_consecutive_blocks: u32,
    /// Fall back after this many blocks in the session.
    #[serde(default)]
    pub fallback_after_total_blocks: u32,
}

/// One tool request to admit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    /// The tool.
    pub tool: String,
    /// The rule specifier the request is matched with: the command, the
    /// path or the URL; the raw arguments for a tool without typed ones.
    pub specifier: String,
    /// The working directory, when the call names one.
    pub cwd: Option<String>,
    /// The risks the request carries (PRD RKT-UX-6).
    pub risk_flags: Vec<RiskFlag>,
    /// The tool's effect class from its descriptor, so policy can tell a
    /// pure read from an effect without a rule store of its own. Absent in
    /// messages written before descriptors existed.
    #[serde(default)]
    pub effect_class: Option<EffectClass>,
    /// The descriptor revision the request is made under.
    #[serde(default)]
    pub descriptor: Option<DescriptorRef>,
    /// What the call touches. Empty in messages written before it existed.
    #[serde(default)]
    pub footprint: RequestFootprint,
    /// `sha256:<hex>` of the canonical arguments the decision covers.
    #[serde(default)]
    pub arguments_digest: Option<String>,
    /// Where the request came from. A request that does not say is the
    /// model's, never a person's (PRD RKT-SF-4).
    #[serde(default = "model_provenance")]
    pub provenance: Provenance,
    /// The action takes only a human answer: a budget or permission
    /// escalation, `/hypercode`, `allow_always` (PRD RKT-SF-4). Policy
    /// allows such a request only with an [`approval`](Self::approval) that
    /// [`ApprovalRef::satisfies_human_only`]: an answer whose approver is a
    /// person principal, `allow_once` or `allow_always` alike, which admits
    /// the one call it answers. It refuses any other approval (a lane
    /// agent's, a machine's or a device's, or one with no approver) with
    /// [`PolicyRefusal::HumanOnlyRequiresPerson`], and a [`SessionGrant`]
    /// never satisfies it, the grant a person's `allow_always` created
    /// included: a later call needs its own answer. With no approval yet the
    /// request is never allowed: policy asks a person, or refuses where the
    /// mode turns questions into refusals (DECISIONS "E1 policy gaps from
    /// Reactor's hv-policy draft (#189)", item 3).
    #[serde(default)]
    pub human_only: bool,
    /// What the call can reach beyond the session (VIBE-3724; integration's
    /// form, Amendments 3 and 4). Written ONLY by the engine's admission from
    /// the resolved call; a value from anywhere else is recomputed there.
    /// Absent, or a word this build does not know, is opaque: no standing
    /// grant matches an opaque call.
    #[serde(
        default,
        deserialize_with = "crate::model::reach_or_opaque",
        skip_serializing_if = "Option::is_none"
    )]
    pub reach: Option<ToolReach>,
    /// When the request is admitted, milliseconds since the Unix epoch.
    /// The engine fills it from the time it is given on every call (its
    /// clock port), at the first admission and again at the recheck before
    /// dispatch. Policy judges every grant's expiry against it, a
    /// [`SessionGrant`] included ([`SessionGrant::is_current`]). Required:
    /// a request with no time could not judge an expiry, and the engine
    /// does not pre-filter grants (DECISIONS item 2).
    pub now_unix_ms: u64,
    /// The approval a person gave this request, on the admission before
    /// dispatch: the shape `AttemptSpec.approval` and `Invocation.approval`
    /// carry, so policy can judge [`human_only`](Self::human_only) by its
    /// approver. `None` before an answer, and in messages written before it
    /// existed. The engine fills it with the admission path (SPEC-TOOLS
    /// PR-T3), beside the other two.
    #[serde(default)]
    pub approval: Option<ApprovalRef>,
}

/// The provenance of a request that does not name one.
fn model_provenance() -> Provenance {
    Provenance::Model
}

/// The trust of a snapshot that does not name one.
fn untrusted() -> WorkspaceTrust {
    WorkspaceTrust::Untrusted
}

/// A policy decision. Deny wins everywhere (PRD RKT-SF-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyDecision {
    /// Run it.
    Allow,
    /// Ask a person first.
    Ask {
        /// Why the request needs an answer.
        reason: String,
    },
    /// Refuse it.
    Deny {
        /// Why. A refusal for a typed cause is exactly one of
        /// [`REFUSAL_REASONS`] ([`PolicyDecision::refused`]).
        reason: String,
    },
}

impl PolicyDecision {
    /// A refusal for a typed cause: its reason is exactly the word.
    pub fn refused(refusal: PolicyRefusal) -> PolicyDecision {
        PolicyDecision::Deny {
            reason: refusal.wire().to_owned(),
        }
    }

    /// The typed cause of a refusal whose reason is exactly one of
    /// [`REFUSAL_REASONS`]; `None` for an allow, a question, or a refusal
    /// in free text.
    pub fn refusal(&self) -> Option<PolicyRefusal> {
        match self {
            PolicyDecision::Deny { reason } => PolicyRefusal::from_wire(reason),
            PolicyDecision::Allow | PolicyDecision::Ask { .. } => None,
        }
    }
}

wire_enum! {
    /// A typed cause of a policy refusal: the policy vocabulary `hv-policy`
    /// returns as [`PolicyDecision::Deny`]'s reason, so the engine, the
    /// journal and a surface match a word, never a sentence. The words are
    /// [`REFUSAL_REASONS`].
    pub enum PolicyRefusal {
        /// A [`ToolRequest::human_only`] request carried an approval that
        /// does not satisfy it: the approver is a lane agent, a machine or
        /// a device, or is not named (DECISIONS "E1 policy gaps from
        /// Reactor's hv-policy draft (#189)", item 3). A person's answer,
        /// `allow_once` or `allow_always`, always satisfies it.
        HumanOnlyRequiresPerson = "human_only_requires_person",
    }
}

/// The words of [`PolicyRefusal`]: the proposed contract value
/// `policy.refusal_reasons`, in variant order.
pub const REFUSAL_REASONS: &[&str] = &["human_only_requires_person"];

/// A decision and where it came from (SPEC-TOOLS decision D-T3, narrowed to
/// refusals). The engine shows the source beside every refusal: the refused
/// tool item carries it (`ToolBody.refused_by`, record word 6). An allow's
/// source is not journaled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    /// The decision.
    pub decision: PolicyDecision,
    /// What decided it.
    pub source: DecisionSource,
    /// The request's risks, in the order of [`RiskFlag::ALL`].
    pub risk_flags: Vec<RiskFlag>,
    /// The id of the rule that decided, when one did.
    pub matched_rule: Option<String>,
}

/// What decided an admission, adjacently tagged (`kind`, `body`). The kind
/// words are [`DECISION_SOURCES`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum DecisionSource {
    /// A protected-floor entry; never bypassed.
    ProtectedFloor {
        /// The entry's pattern.
        pattern: String,
        /// The layer that added it.
        layer: Layer,
    },
    /// A rule.
    Rule {
        /// The rule's id.
        id: String,
        /// Its layer.
        layer: Layer,
        /// What it does.
        effect: RuleEffect,
    },
    /// A session grant from `allow_always`.
    Grant {
        /// The request whose answer granted it.
        request: String,
    },
    /// A session grant matched the request but had expired at its
    /// [`ToolRequest::now_unix_ms`], so it did not decide: the decision is
    /// what the request gets without it. Policy, never the engine, judges
    /// the expiry, so it is recorded here (DECISIONS "E1 policy gaps from
    /// Reactor's hv-policy draft (#189)", item 2).
    GrantExpired {
        /// The request whose answer granted it.
        request: String,
        /// When it stopped covering calls.
        expires_at_unix_ms: u64,
    },
    /// The permission mode, when nothing more specific matched.
    Mode {
        /// The effective mode.
        mode: PermissionMode,
    },
    /// The workspace's trust.
    Trust {
        /// The trust.
        trust: WorkspaceTrust,
    },
    /// A hook, set by the engine when a hook decided.
    Hook {
        /// The hook record's id.
        id: String,
        /// Its class.
        class: HookClass,
    },
    /// The executor's sandbox refused, set by the engine.
    Sandbox,
    /// The command parser could not account for the command.
    Opaque,
    /// A person's answer to an approval, set by the engine, or by policy
    /// when it judges the approval a request carries
    /// ([`ToolRequest::approval`], for a `human_only` request).
    Approval {
        /// The request answered.
        request: String,
        /// The surface that answered, as the host asserted it.
        answered_via: Option<String>,
    },
    /// An approval expired; the fallback is deny. Set by the engine.
    Expiry {
        /// The request that expired.
        request: String,
    },
}

/// The kind words of [`DecisionSource`]: the proposed contract value
/// `policy.decision_sources` (SPEC-TOOLS section 11.1), in variant order.
pub const DECISION_SOURCES: &[&str] = &[
    "protected_floor",
    "rule",
    "grant",
    "grant_expired",
    "mode",
    "trust",
    "hook",
    "sandbox",
    "opaque",
    "approval",
    "expiry",
];

impl DecisionSource {
    /// The source's kind word, one of [`DECISION_SOURCES`].
    pub fn word(&self) -> &'static str {
        match self {
            DecisionSource::ProtectedFloor { .. } => "protected_floor",
            DecisionSource::Rule { .. } => "rule",
            DecisionSource::Grant { .. } => "grant",
            DecisionSource::GrantExpired { .. } => "grant_expired",
            DecisionSource::Mode { .. } => "mode",
            DecisionSource::Trust { .. } => "trust",
            DecisionSource::Hook { .. } => "hook",
            DecisionSource::Sandbox => "sandbox",
            DecisionSource::Opaque => "opaque",
            DecisionSource::Approval { .. } => "approval",
            DecisionSource::Expiry { .. } => "expiry",
        }
    }
}

/// The policy port (PRD RKT-SF-1; decision A11). `hv-policy` implements it
/// over the supplied snapshot only.
pub trait PolicyPort {
    /// Admit `request` under `snapshot`: the decision and its source.
    fn admit(&self, snapshot: &PolicySnapshot, request: &ToolRequest) -> Admission;

    /// The decision alone: [`PolicyPort::admit`]'s.
    fn decide(&self, snapshot: &PolicySnapshot, request: &ToolRequest) -> PolicyDecision {
        self.admit(snapshot, request).decision
    }
}
