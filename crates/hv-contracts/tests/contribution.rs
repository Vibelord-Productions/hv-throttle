//! Spec B section 4.6: the contribution types and the tier table (PRD
//! section 5B.13, RKT-PL-1 to RKT-PL-7, RKT-CF-6, RKT-CF-7).

mod contract_values;

use std::collections::BTreeSet;

use contract_values::{forbidden_keys, keys_of, list, variant_name};
use hv_contracts::contribution::{
    AgentContribution, AgentDefinition, CommandContribution, Contribution, ContributionError,
    ContributionHeader, ContributionKind, EngineContribution, EngineKindContribution,
    FileContribution, HOOK_BLOCK_EXIT_CODE, HookClass, HookContribution, HookDecision, HookEvent,
    HookInput, HookResult, InvocationChannel, McpServerContribution, McpTransport,
    NarrowingContribution, PROFILE_AGENT_TOOLS, PanelContribution, PermissionRule, ProfileAgent,
    ROLES, RuleDecision, SelectorPreference, Tier, ToolContribution, check_contribution,
};
use hv_contracts::ident::{Generation, Name};
use hv_contracts::model::{ModelRef, RequestClass};
use hv_contracts::ports::capability::ToolDescriptor;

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

fn header(id: &str, tier: Tier) -> ContributionHeader {
    ContributionHeader {
        id: id.to_owned(),
        version: 1,
        digest: DIGEST.to_owned(),
        tier,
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
        tools: vec!["read".to_owned()],
        permissions: vec![PermissionRule {
            tool: "shell".to_owned(),
            specifier: "cargo test".to_owned(),
            decision: RuleDecision::Ask,
        }],
        prompt: "Review the diff.".to_owned(),
        mcp_servers: vec!["pkg/search".to_owned()],
    }
}

fn selector() -> SelectorPreference {
    SelectorPreference {
        header: header("pkg/prefer", Tier::Script),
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
        Contribution::McpServer(McpServerContribution {
            header: header("pkg/search", Tier::Declarative),
            path: "mcp/search.json".to_owned(),
            transport: McpTransport::Stdio,
            url_or_argv: "search-server --stdio".to_owned(),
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
        K::McpServer,
        K::Theme,
        K::Keymap,
        K::StatusLineScript,
        K::Roles,
        K::Ratings,
    ];
    let script = [K::Command, K::Tool, K::Hook, K::SelectorPreference];
    let process = [K::Tool, K::Engine, K::Panel];
    for kind in ContributionKind::ALL {
        assert_eq!(Tier::Declarative.allows(kind), declarative.contains(&kind));
        assert_eq!(Tier::Script.allows(kind), script.contains(&kind));
        assert_eq!(Tier::Process.allows(kind), process.contains(&kind));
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
    let mut panel = contributions[13].clone();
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

    let classes: Vec<String> = [HookClass::Security, HookClass::Privacy, HookClass::Advisory]
        .iter()
        .map(variant_name)
        .collect();
    assert_eq!(classes, list("hooks.classes", "values"));
    assert!(HookClass::Security.fails_closed());
    assert!(HookClass::Privacy.fails_closed());
    assert!(!HookClass::Advisory.fails_closed());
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
