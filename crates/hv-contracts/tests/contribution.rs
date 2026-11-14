//! Spec B section 4.6: the contribution types and the tier table (PRD
//! section 5B.13, RKT-PL-1 to RKT-PL-7, RKT-CF-6, RKT-CF-7; decisions A44 and
//! A45).

mod contract_values;

use std::collections::BTreeSet;

use contract_values::{forbidden_keys, keys_of, list, variant_name};
use hv_contracts::contribution::{
    AgentContribution, AgentDefinition, CommandContribution, Contribution, ContributionError,
    ContributionHeader, ContributionKind, ENGINE_ONLY_PORT_EVENTS, EngineContribution,
    EngineKindContribution, FileContribution, HOOK_BLOCK_EXIT_CODE, HookClass, HookContribution,
    HookDecision, HookEvent, HookInput, HookResult, InvocationChannel, NarrowingContribution,
    PROFILE_AGENT_TOOLS, PanelContribution, PermissionRule, PortEvent, ProfileAgent, ROLES,
    RuleDecision, SelectorPreference, Tier, ToolContribution, check_contribution,
};
use hv_contracts::ident::{Generation, Name, ShortText, TEXT_MAX_BYTES};
use hv_contracts::model::{ModelRef, RequestClass, WireEnum};
use hv_contracts::ports::capability::ToolDescriptor;
use hv_contracts::ports::hooks::HookEvent as PortHookEvent;

/// Keys no contribution may have at any depth (PRD RKT-TH-0, RKT-SF-2,
/// RKT-CE-4, RKT-PL-2).
const CONTROL_KEYS: &[&str] = &[
    "url",
    "endpoint",
    "base_url",
    "api_key",
    "token",
    "account",
    "capacity_class",
    "ttl",
    "cache_key",
    "grant",
    "budget",
    "adoption_mode",
    "spend",
];

const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// An action `hv-capabilities` imports from an MCP server (A44).
const MCP_ACTION: &str = "external.mcp.search.query";

fn header(id: &str, tier: Tier) -> ContributionHeader {
    ContributionHeader {
        id: id.to_owned(),
        version: 1,
        digest: DIGEST.to_owned(),
        tier,
        strategy: None,
    }
}

fn file(id: &str) -> FileContribution {
    FileContribution {
        header: header(id, Tier::Declarative),
        path: "files/item.md".to_owned(),
    }
}

fn agent() -> AgentDefinition {
    AgentDefinition {
        name: "reviewer".to_owned(),
        role: "review".to_owned(),
        model: Some(ModelRef {
            pool: Name::new("claude").unwrap(),
            model: Name::new("fable").unwrap(),
            effort: Some(Name::new("high").unwrap()),
        }),
        effort: Some("high".to_owned()),
        tools: vec!["read".to_owned(), MCP_ACTION.to_owned()],
        permissions: vec![PermissionRule {
            tool: "shell".to_owned(),
            specifier: "cargo test".to_owned(),
            decision: RuleDecision::Ask,
        }],
        prompt: "Review the diff.".to_owned(),
    }
}

fn selector() -> SelectorPreference {
    SelectorPreference {
        header: header("pkg/prefer", Tier::Declarative),
        reorder: vec!["a".to_owned(), "b".to_owned()],
        narrow_to: Some(vec!["b".to_owned()]),
    }
}

fn command(slash: &str, action: &str) -> CommandContribution {
    CommandContribution {
        header: header("pkg/command", Tier::Declarative),
        slash: slash.to_owned(),
        action: action.to_owned(),
        visibility: vec![InvocationChannel::Palette, InvocationChannel::Cli],
    }
}

/// One fully populated contribution of every kind.
fn every_contribution() -> Vec<Contribution> {
    vec![
        Contribution::Skill(file("pkg/skill")),
        Contribution::Agent(AgentContribution {
            header: header("pkg/agent", Tier::Declarative),
            definition: agent(),
        }),
        Contribution::Workflow(file("pkg/workflow")),
        Contribution::Command(command("deploy", "action.run")),
        Contribution::Hook(HookContribution {
            header: header("pkg/hook", Tier::Declarative),
            event: HookEvent::PreTool,
            class: HookClass::Security,
            matcher: Some("shell".to_owned()),
            timeout_ms: Some(5_000),
            blocking: true,
        }),
        Contribution::Theme(file("pkg/theme")),
        Contribution::Keymap(file("pkg/keymap")),
        Contribution::StatusLineScript(file("pkg/status")),
        Contribution::Roles(NarrowingContribution {
            header: header("pkg/roles", Tier::Declarative),
            path: "roles.json".to_owned(),
            narrowing_only: true,
        }),
        Contribution::Ratings(NarrowingContribution {
            header: header("pkg/ratings", Tier::Declarative),
            path: "ratings.json".to_owned(),
            narrowing_only: true,
        }),
        Contribution::Tool(ToolContribution {
            header: header("pkg/tool", Tier::Process),
            descriptor: ToolDescriptor::conservative("search", "Search the index."),
        }),
        Contribution::SelectorPreference(selector()),
        Contribution::Panel(PanelContribution {
            header: header("pkg/panel", Tier::Process),
            name: "builds".to_owned(),
            schema: "lanes.panel/1".to_owned(),
            actions: vec!["action.run".to_owned()],
            max_bytes: 65_536,
        }),
        Contribution::Engine(EngineContribution {
            header: header("pkg/engine", Tier::Process),
            name: "acp-agent".to_owned(),
            protocol: "rocket.app/1".to_owned(),
            kind: EngineKindContribution::Acp,
        }),
    ]
}

#[test]
fn tier_table_is_closed() {
    use ContributionKind as K;
    let declarative = [
        K::Skill,
        K::Agent,
        K::Workflow,
        K::Command,
        K::Hook,
        K::Theme,
        K::Keymap,
        K::StatusLineScript,
        K::Roles,
        K::Ratings,
        K::SelectorPreference,
    ];
    let process = [K::Tool, K::Engine, K::Panel];
    let script = [K::Tool, K::Hook];
    for kind in ContributionKind::ALL {
        assert_eq!(Tier::Declarative.allows(kind), declarative.contains(&kind));
        assert_eq!(Tier::Process.allows(kind), process.contains(&kind));
        assert_eq!(Tier::Script.allows(kind), script.contains(&kind));
        assert!(!Tier::Wasm.allows(kind), "{kind:?}");
    }
    // Every kind is allowed by some tier.
    for kind in ContributionKind::ALL {
        assert!(Tier::ALL.iter().any(|tier| tier.allows(kind)), "{kind:?}");
    }
    // The fixtures cover every kind once and all pass.
    let contributions = every_contribution();
    let kinds: BTreeSet<String> = contributions
        .iter()
        .map(|c| variant_name(&c.kind()))
        .collect();
    assert_eq!(kinds.len(), ContributionKind::ALL.len());
    for contribution in &contributions {
        assert_eq!(check_contribution(contribution), Ok(()), "{contribution:?}");
    }
    // A kind outside its tier is refused, never ignored.
    let mut panel = contributions[12].clone();
    if let Contribution::Panel(c) = &mut panel {
        c.header.tier = Tier::Declarative;
    }
    assert_eq!(
        check_contribution(&panel),
        Err(ContributionError::TierForbids {
            tier: Tier::Declarative,
            kind: K::Panel,
        })
    );
    let mut wasm = contributions[0].clone();
    if let Contribution::Skill(c) = &mut wasm {
        c.header.tier = Tier::Wasm;
    }
    assert!(matches!(
        check_contribution(&wasm),
        Err(ContributionError::TierForbids { .. })
    ));
}

/// Set a contribution's tier.
fn at_tier(mut contribution: Contribution, tier: Tier) -> Contribution {
    match &mut contribution {
        Contribution::Skill(c)
        | Contribution::Workflow(c)
        | Contribution::Theme(c)
        | Contribution::Keymap(c)
        | Contribution::StatusLineScript(c) => c.header.tier = tier,
        Contribution::Agent(c) => c.header.tier = tier,
        Contribution::Command(c) => c.header.tier = tier,
        Contribution::Hook(c) => c.header.tier = tier,
        Contribution::Roles(c) | Contribution::Ratings(c) => c.header.tier = tier,
        Contribution::Tool(c) => c.header.tier = tier,
        Contribution::SelectorPreference(c) => c.header.tier = tier,
        Contribution::Panel(c) => c.header.tier = tier,
        Contribution::Engine(c) => c.header.tier = tier,
    }
    contribution
}

#[test]
fn script_tier_allows_only_the_adapter_kinds() {
    // A45 as amended by decision 20: the script tier is the QuickJS
    // compatibility adapter, which hosts tools and hooks. A command stays a
    // declarative alias of an existing ActionId (PLG-FR-03). The WASM tier
    // still allows nothing.
    use ContributionKind as K;
    let adapter = [K::Tool, K::Hook];
    for kind in ContributionKind::ALL {
        assert_eq!(
            Tier::Script.allows(kind),
            adapter.contains(&kind),
            "{kind:?}"
        );
        assert!(!Tier::Wasm.allows(kind), "Wasm allows {kind:?}");
    }
    assert!(!Tier::Script.allows(K::Command));
    for contribution in every_contribution() {
        let kind = contribution.kind();
        for tier in [Tier::Script, Tier::Wasm] {
            let checked = check_contribution(&at_tier(contribution.clone(), tier));
            if tier == Tier::Script && adapter.contains(&kind) {
                assert_eq!(checked, Ok(()), "{tier:?} {kind:?}");
            } else {
                let refused = ContributionError::TierForbids { tier, kind };
                assert_eq!(checked, Err(refused), "{tier:?} {kind:?}");
            }
        }
    }
    // Every kind keeps a declarative or process tier, so no kind depends on
    // the adapter, and no kind runs at the WASM tier.
    for kind in ContributionKind::ALL {
        let tiers: Vec<Tier> = Tier::ALL
            .into_iter()
            .filter(|tier| tier.allows(kind))
            .collect();
        assert!(
            tiers
                .iter()
                .any(|t| matches!(t, Tier::Declarative | Tier::Process)),
            "{kind:?}: {tiers:?}"
        );
        assert!(!tiers.contains(&Tier::Wasm), "{kind:?}: {tiers:?}");
    }
}

#[test]
fn selector_preference_is_declarative() {
    // A45: a selector preference is data, a reorder or narrowing inside the
    // effective policy, so it is declarative and never script: the script
    // tier hosts only tools and hooks.
    use ContributionKind as K;
    assert!(Tier::Declarative.allows(K::SelectorPreference));
    for tier in [Tier::Script, Tier::Process, Tier::Wasm] {
        assert!(!tier.allows(K::SelectorPreference), "{tier:?}");
    }
    let declarative = Contribution::SelectorPreference(selector());
    assert_eq!(selector().header.tier, Tier::Declarative);
    assert_eq!(check_contribution(&declarative), Ok(()));
    let script = at_tier(declarative, Tier::Script);
    assert_eq!(
        check_contribution(&script),
        Err(ContributionError::TierForbids {
            tier: Tier::Script,
            kind: K::SelectorPreference,
        })
    );
}

#[test]
fn mcp_server_is_not_an_engine_kind() {
    // A44: hv-capabilities hosts MCP servers and imports them as
    // `external.mcp` actions; the engine reaches them only through
    // CapabilityPort, so neither the kind nor a contribution decodes here.
    let kinds: Vec<String> = ContributionKind::ALL.iter().map(variant_name).collect();
    assert_eq!(kinds.len(), 14);
    assert!(!kinds.iter().any(|k| k.contains("mcp")), "{kinds:?}");
    let kind = serde_json::from_value::<ContributionKind>(serde_json::json!("mcp_server"));
    assert!(kind.is_err());
    // The old contribution, complete, no longer decodes.
    let server = serde_json::json!({
        "mcp_server": {
            "header": {
                "id": "pkg/search",
                "version": 1,
                "digest": DIGEST,
                "tier": "declarative",
            },
            "path": "mcp/search.json",
            "transport": "stdio",
            "url_or_argv": "search-server --stdio",
        }
    });
    assert!(serde_json::from_value::<Contribution>(server).is_err());
}

#[test]
fn an_agent_names_mcp_actions_never_servers() {
    // Rocket!'s ruling on RKT-CF-6: a per-agent MCP subset is `external.mcp`
    // ActionIds in the tool list. hv-capabilities resolves which hosted
    // contribution serves each action, so the definition names no server.
    let definition = agent();
    assert!(definition.tools.iter().any(|t| t == MCP_ACTION));
    assert_eq!(definition.check(), Ok(()));
    let contribution = Contribution::Agent(AgentContribution {
        header: header("pkg/agent", Tier::Declarative),
        definition: definition.clone(),
    });
    assert_eq!(check_contribution(&contribution), Ok(()));
    let keys = keys_of(&definition);
    assert!(keys.contains("tools"), "{keys:?}");
    assert!(!keys.contains("mcp_servers"), "{keys:?}");

    // A definition that names MCP servers does not decode, alone or inside
    // a contribution.
    let mut named = serde_json::to_value(&definition).unwrap();
    named["mcp_servers"] = serde_json::json!(["pkg/search"]);
    let decoded = serde_json::from_value::<AgentDefinition>(named.clone());
    assert!(decoded.is_err());
    let mut wrapped = serde_json::to_value(&contribution).unwrap();
    wrapped["agent"]["definition"] = named;
    let decoded = serde_json::from_value::<Contribution>(wrapped);
    assert!(decoded.is_err());

    // The profile agent never gains one.
    let mut profile = ProfileAgent::definition();
    profile.tools.push(MCP_ACTION.to_owned());
    let refused = ContributionError::ProfileAgentTool(MCP_ACTION.to_owned());
    assert_eq!(profile.check(), Err(refused));
}

#[test]
fn profile_agent_never_gains_tools() {
    let definition = ProfileAgent::definition();
    assert_eq!(definition.check(), Ok(()));
    assert_eq!(definition.role, "research");
    assert_eq!(ProfileAgent::REQUEST_CLASS, RequestClass::Profile);
    assert_eq!(definition.tools, list("profile_agent.tools", "values"));
    assert_eq!(PROFILE_AGENT_TOOLS, list("profile_agent.tools", "values"));

    let mut widened = definition.clone();
    widened.tools.push("shell".to_owned());
    assert_eq!(
        widened.check(),
        Err(ContributionError::ProfileAgentTool("shell".to_owned()))
    );
    // Another agent may use other tools.
    assert_eq!(agent().check(), Ok(()));
    let mut unknown_role = agent();
    unknown_role.role = "boss".to_owned();
    assert_eq!(
        unknown_role.check(),
        Err(ContributionError::UnknownRole("boss".to_owned()))
    );
    assert_eq!(ROLES, list("roles", "values"));
}

#[test]
fn selector_preference_cannot_widen() {
    assert_eq!(selector().check(), Ok(()));
    let mut widened = selector();
    widened.narrow_to = Some(vec!["c".to_owned()]);
    assert_eq!(
        widened.check(),
        Err(ContributionError::NarrowOutsideReorder("c".to_owned()))
    );
    let keys: Vec<String> = keys_of(&selector()).into_iter().collect();
    assert_eq!(keys, ["header", "narrow_to", "reorder"]);
}

#[test]
fn command_contribution_aliases_an_existing_action_only() {
    assert_eq!(command("deploy", "action.run").check(), Ok(()));
    assert_eq!(
        command("deploy", "action.nope").check(),
        Err(ContributionError::UnknownActionId("action.nope".to_owned()))
    );
    assert_eq!(
        command("config", "action.run").check(),
        Err(ContributionError::ReservedSlash("config".to_owned()))
    );
    assert_eq!(
        command("/deploy", "action.run").check(),
        Err(ContributionError::ReservedSlash("/deploy".to_owned()))
    );
}

#[test]
fn hook_block_is_exit_code_two() {
    assert_eq!(HOOK_BLOCK_EXIT_CODE, 2);
    let pinned = contract_values::values()["hooks.block_exit_code"]["values"].clone();
    assert_eq!(pinned, serde_json::Value::from(HOOK_BLOCK_EXIT_CODE));

    let block: HookResult = serde_json::from_value(serde_json::json!({
        "decision": { "block": { "reason": "protected path" } },
        "exit_code": 2,
    }))
    .unwrap();
    assert!(matches!(block.decision(), HookDecision::Block { .. }));
    assert_eq!(block.exit_code(), 2);

    let inconsistent = serde_json::json!({
        "decision": { "block": { "reason": "protected path" } },
        "exit_code": 0,
    });
    assert!(serde_json::from_value::<HookResult>(inconsistent).is_err());
    let continue_with_two = serde_json::json!({ "decision": "continue", "exit_code": 2 });
    assert!(serde_json::from_value::<HookResult>(continue_with_two).is_err());
    assert_eq!(
        HookResult::new(HookDecision::Continue, 2),
        Err(ContributionError::InconsistentHook { exit_code: 2 })
    );
    let rewrite = HookResult::new(
        HookDecision::Rewrite {
            arguments: "cargo test -q".to_owned(),
        },
        0,
    )
    .unwrap();
    let json = serde_json::to_value(&rewrite).unwrap();
    assert_eq!(serde_json::from_value::<HookResult>(json).unwrap(), rewrite);

    let classes: Vec<String> = HookClass::ALL.iter().map(variant_name).collect();
    assert_eq!(classes, list("hooks.classes", "values"));
    assert!(HookClass::Security.fails_closed());
    assert!(HookClass::Privacy.fails_closed());
    assert!(!HookClass::Advisory.fails_closed());
    assert!(!HookClass::Compaction.fails_closed());
}

#[test]
fn no_control_field_anywhere() {
    let input = HookInput {
        event: HookEvent::PostTool,
        contribution: header("pkg/hook", Tier::Declarative).reference(),
        thread: "t-1".to_owned(),
        turn: "turn-1".to_owned(),
        revision: 3,
        generation: Generation(1),
        payload: "{}".to_owned(),
    };
    let mut documents = vec![serde_json::to_value(&input).unwrap()];
    for contribution in every_contribution() {
        documents.push(serde_json::to_value(&contribution).unwrap());
    }
    for document in &documents {
        assert_eq!(
            forbidden_keys(document, CONTROL_KEYS),
            Vec::<String>::new(),
            "{document}"
        );
    }
    // Sabotage: a planted credential field is caught.
    let mut planted = documents[1].clone();
    planted["skill"]["header"]["api_key"] = serde_json::Value::from("planted");
    assert_eq!(forbidden_keys(&planted, CONTROL_KEYS), ["api_key"]);
}

#[test]
fn ids_are_namespaced() {
    assert_eq!(header("pkg/tool", Tier::Script).check(), Ok(()));
    assert_eq!(header("pkg-2/tool.v2_x", Tier::Script).check(), Ok(()));
    for bad in ["tool", "Pkg/Tool", "pkg//x", "/tool", "pkg/", "pkg/a/b"] {
        assert_eq!(
            header(bad, Tier::Script).check(),
            Err(ContributionError::BadId(bad.to_owned())),
            "{bad}"
        );
    }
    let mut bad_digest = header("pkg/tool", Tier::Script);
    bad_digest.digest = "sha256:abc".to_owned();
    assert!(matches!(
        bad_digest.check(),
        Err(ContributionError::BadDigest(_))
    ));
}

#[test]
fn file_paths_stay_inside_the_package_and_narrowing_is_fixed() {
    for bad in ["", "/etc/passwd", "../outside", "a/../../b"] {
        let mut skill = file("pkg/skill");
        skill.path = bad.to_owned();
        assert!(
            matches!(
                check_contribution(&Contribution::Skill(skill)),
                Err(ContributionError::BadPath(_))
            ),
            "{bad:?}"
        );
    }
    let widening = Contribution::Roles(NarrowingContribution {
        header: header("pkg/roles", Tier::Declarative),
        path: "roles.json".to_owned(),
        narrowing_only: false,
    });
    assert_eq!(
        check_contribution(&widening),
        Err(ContributionError::NotNarrowing(ContributionKind::Roles))
    );
}

#[test]
fn every_manifest_hook_word_decodes_to_one_port_event() {
    // Rocket!'s ruling: one hook event enum, the port's. The manifest's words
    // are an alias table onto it, defined once in HookEvent::port_event and
    // pinned here.
    let table: Vec<(String, PortEvent)> = HookEvent::ALL
        .iter()
        .map(|event| (variant_name(event), event.port_event()))
        .collect();
    let expected = [
        ("pre_tool", PortEvent::Event(PortHookEvent::PreToolUse)),
        ("post_tool", PortEvent::Event(PortHookEvent::PostToolUse)),
        ("turn", PortEvent::Event(PortHookEvent::Stop)),
        ("session", PortEvent::Unmapped),
        (
            "pre_compaction",
            PortEvent::Event(PortHookEvent::PreCompaction),
        ),
        (
            "post_compaction",
            PortEvent::Event(PortHookEvent::PostCompaction),
        ),
        ("notification", PortEvent::Unmapped),
    ]
    .map(|(word, port)| (word.to_owned(), port));
    assert_eq!(table, expected);

    // No word is pending: the compaction hook point added the port's
    // compaction events (RKT-CM-3, correction X9).
    for event in HookEvent::ALL {
        assert_ne!(event.port_event(), PortEvent::Pending, "{event:?}");
    }

    // Each port event is reached by exactly one manifest word, or by none
    // and documented as engine-only.
    for port in PortHookEvent::ALL {
        let words = HookEvent::ALL
            .iter()
            .filter(|event| event.port_event() == PortEvent::Event(*port))
            .count();
        let engine_only = ENGINE_ONLY_PORT_EVENTS.contains(port);
        assert_eq!(
            (words, engine_only),
            (usize::from(!engine_only), engine_only),
            "{port}"
        );
    }
    let distinct: BTreeSet<&PortHookEvent> = ENGINE_ONLY_PORT_EVENTS.iter().collect();
    assert_eq!(distinct.len(), ENGINE_ONLY_PORT_EVENTS.len());
}

/// A compaction hook: the compaction class at `event`, with no matcher.
fn compaction_hook(event: HookEvent, blocking: bool) -> HookContribution {
    HookContribution {
        header: header("pkg/keep-targets", Tier::Declarative),
        event,
        class: HookClass::Compaction,
        matcher: None,
        timeout_ms: Some(2_000),
        blocking,
    }
}

#[test]
fn hook_wire_spellings_are_pinned() {
    // Correction X9 splits compaction into two events and adds one class.
    let events: Vec<String> = HookEvent::ALL.iter().map(variant_name).collect();
    assert_eq!(
        events,
        [
            "pre_tool",
            "post_tool",
            "turn",
            "session",
            "pre_compaction",
            "post_compaction",
            "notification",
        ]
    );
    let compaction: Vec<HookEvent> = HookEvent::ALL
        .into_iter()
        .filter(|event| event.is_compaction())
        .collect();
    assert_eq!(
        compaction,
        [HookEvent::PreCompaction, HookEvent::PostCompaction]
    );
    // The single event that ran "around compaction" no longer decodes.
    let old = serde_json::from_value::<HookEvent>(serde_json::json!("compaction"));
    assert!(old.is_err());

    // The X9 amendment now supplies the complete class vocabulary.
    let classes: Vec<String> = HookClass::ALL.iter().map(variant_name).collect();
    let expected = list("hooks.classes", "values");
    assert_eq!(classes, expected);
    assert!(!HookClass::Compaction.fails_closed());
}

#[test]
fn compaction_hooks_keep_their_bounds() {
    // Valid: a pre-compaction hook the summary call waits for, and a
    // post-compaction hook nothing waits for.
    for hook in [
        compaction_hook(HookEvent::PreCompaction, true),
        compaction_hook(HookEvent::PreCompaction, false),
        compaction_hook(HookEvent::PostCompaction, false),
    ] {
        assert_eq!(hook.check(), Ok(()), "{hook:?}");
        assert_eq!(check_contribution(&Contribution::Hook(hook)), Ok(()));
    }
    let refused = |hook: &HookContribution| ContributionError::CompactionHook {
        event: hook.event,
        class: hook.class,
    };
    // A compaction event takes only the compaction class: a fail-closed
    // class could stop compaction, and an advisory one could block.
    for class in [HookClass::Security, HookClass::Privacy, HookClass::Advisory] {
        for event in [HookEvent::PreCompaction, HookEvent::PostCompaction] {
            let mut hook = compaction_hook(event, false);
            hook.class = class;
            assert_eq!(hook.check(), Err(refused(&hook)), "{class:?} {event:?}");
            let contribution = Contribution::Hook(hook.clone());
            assert_eq!(check_contribution(&contribution), Err(refused(&hook)));
        }
    }
    // The compaction class runs at no other event.
    for event in HookEvent::ALL.into_iter().filter(|e| !e.is_compaction()) {
        let mut hook = compaction_hook(HookEvent::PreCompaction, false);
        hook.event = event;
        assert_eq!(hook.check(), Err(refused(&hook)), "{event:?}");
    }
    // A compaction hook matches no tool call.
    let mut matched = compaction_hook(HookEvent::PreCompaction, true);
    matched.matcher = Some("shell".to_owned());
    assert_eq!(matched.check(), Err(refused(&matched)));
    // Nothing waits for a post-compaction hook.
    let waits = compaction_hook(HookEvent::PostCompaction, true);
    assert_eq!(waits.check(), Err(refused(&waits)));
    // The deferred tiers allow no compaction hook either.
    for tier in [Tier::Script, Tier::Wasm] {
        let hook = Contribution::Hook(compaction_hook(HookEvent::PreCompaction, true));
        assert_eq!(
            check_contribution(&at_tier(hook, tier)),
            Err(ContributionError::TierForbids {
                tier,
                kind: ContributionKind::Hook,
            })
        );
    }
    // Other hooks are untouched.
    let mut tool_hook = compaction_hook(HookEvent::PreTool, true);
    tool_hook.class = HookClass::Security;
    tool_hook.matcher = Some("shell".to_owned());
    assert_eq!(tool_hook.check(), Ok(()));
}

/// A steer result.
fn steer(text: &str) -> HookResult {
    HookResult::new(
        HookDecision::Steer {
            instructions: ShortText::new(text).unwrap(),
        },
        0,
    )
    .unwrap()
}

/// The refusal of a decision the event does not take.
fn refused_at(event: HookEvent) -> Result<(), ContributionError> {
    Err(ContributionError::HookDecisionRefused { event })
}

#[test]
fn a_compaction_hook_continues_or_steers_only() {
    const BUDGET: usize = 1024;
    let go_on = HookResult::new(HookDecision::Continue, 0).unwrap();
    let block = HookResult::new(
        HookDecision::Block {
            reason: "no".to_owned(),
        },
        HOOK_BLOCK_EXIT_CODE,
    )
    .unwrap();
    let rewrite = HookResult::new(
        HookDecision::Rewrite {
            arguments: "x".to_owned(),
        },
        0,
    )
    .unwrap();
    let keep = steer("Keep the failing target labels and the invocation id.");

    // Before the summary call: go on or steer, inside the budget.
    let pre = HookEvent::PreCompaction;
    assert_eq!(go_on.check_at(pre, BUDGET), Ok(()));
    assert_eq!(keep.check_at(pre, BUDGET), Ok(()));
    // After the swap: go on only.
    let post = HookEvent::PostCompaction;
    assert_eq!(go_on.check_at(post, BUDGET), Ok(()));
    assert_eq!(keep.check_at(post, BUDGET), refused_at(post));
    // A compaction hook never blocks or rewrites: compaction goes on.
    for event in [pre, post] {
        assert_eq!(block.check_at(event, BUDGET), refused_at(event));
        assert_eq!(rewrite.check_at(event, BUDGET), refused_at(event));
    }
    // Only a compaction steers; other events keep their decisions.
    for event in HookEvent::ALL.into_iter().filter(|e| !e.is_compaction()) {
        assert_eq!(keep.check_at(event, BUDGET), refused_at(event));
        assert_eq!(block.check_at(event, BUDGET), Ok(()));
        assert_eq!(rewrite.check_at(event, BUDGET), Ok(()));
    }
    // The budget is an input (a registered setting): a steer over it
    // contributes nothing.
    let over = steer(&"k".repeat(BUDGET + 1));
    assert_eq!(
        over.check_at(pre, BUDGET),
        Err(ContributionError::BadSteer {
            bytes: BUDGET + 1,
            budget: BUDGET,
        })
    );
    assert_eq!(steer(&"k".repeat(BUDGET)).check_at(pre, BUDGET), Ok(()));
    // A steer is short text: never empty, and never above the setting's
    // ceiling, TEXT_MAX_BYTES, whatever the budget.
    for instructions in [String::new(), "k".repeat(TEXT_MAX_BYTES + 1)] {
        let wire = serde_json::json!({
            "decision": { "steer": { "instructions": instructions } },
            "exit_code": 0,
        });
        assert!(serde_json::from_value::<HookResult>(wire).is_err());
    }
    let ceiling = steer(&"k".repeat(TEXT_MAX_BYTES));
    assert_eq!(ceiling.check_at(pre, TEXT_MAX_BYTES), Ok(()));
    assert!(keep.check_at(pre, 8).is_err());

    // The wire form: a steer is a decision with exit code 0, never 2.
    let json = serde_json::to_value(&keep).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "decision": {
                "steer": {
                    "instructions": "Keep the failing target labels and the invocation id."
                }
            },
            "exit_code": 0,
        })
    );
    assert_eq!(serde_json::from_value::<HookResult>(json).unwrap(), keep);
    let steer_with_two = serde_json::json!({
        "decision": { "steer": { "instructions": "keep" } },
        "exit_code": 2,
    });
    assert!(serde_json::from_value::<HookResult>(steer_with_two).is_err());
    // A steer carries no control field.
    assert_eq!(
        forbidden_keys(&serde_json::to_value(&keep).unwrap(), CONTROL_KEYS),
        Vec::<String>::new()
    );
}

#[test]
fn strategy_tier_registration() {
    use hv_contracts::contribution::StrategyRole;
    use hv_contracts::ports::capability::EffectClass;
    for role in StrategyRole::ALL {
        let mut tool = ToolContribution {
            header: header("pkg/strategy", Tier::Script),
            descriptor: ToolDescriptor::conservative("strategy", "Propose a plan."),
        };
        tool.descriptor.effect_class = EffectClass::PureRead;
        assert!(check_contribution(&Contribution::Tool(tool.clone())).is_ok());
        tool.header.strategy = Some(role);
        assert_eq!(
            check_contribution(&Contribution::Tool(tool.clone())),
            Err(ContributionError::StrategyTier)
        );
        tool.header.tier = Tier::Process;
        assert!(check_contribution(&Contribution::Tool(tool.clone())).is_ok());
        let encoded = serde_json::to_value(&tool).unwrap();
        let decoded: ToolContribution = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(decoded, tool);
        let mut unknown = encoded;
        unknown["header"]["strategy"] = serde_json::json!("context_selection");
        assert!(serde_json::from_value::<ToolContribution>(unknown).is_err());
        tool.descriptor.effect_class = EffectClass::External;
        assert_eq!(
            check_contribution(&Contribution::Tool(tool)),
            Err(ContributionError::StrategyEffect)
        );
    }
    println!(
        "FR-131: Tier::Script strategy refused as strategy_tier; ordinary script tools still register"
    );
}
