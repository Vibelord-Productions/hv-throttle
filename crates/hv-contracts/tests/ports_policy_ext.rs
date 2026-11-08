//! SPEC-TOOLS section 10.2, `ports_policy_ext.rs`: the policy port's
//! extensions (section 5.1; decision D-T3; PRD RKT-SF-1, RKT-SF-4).
//!
//! A snapshot and a request written before the extensions still decode, and
//! a request that names no provenance is the model's, never a person's; the
//! layer words are the registry's; the decision sources have their words;
//! `decide` is `admit`'s decision; a session grant has a scope ceiling with
//! a required expiry; permission modes rank in the registry's
//! restrictiveness order, never in variant order.

mod contract_values;

use contract_values::list;
use hv_contracts::model::{RiskFlag, WireEnum};
use hv_contracts::ports::capability::EffectClass;
use hv_contracts::ports::hooks::HookClass;
use hv_contracts::ports::inference::Provenance;
use hv_contracts::ports::policy::{
    Admission, AutoState, DECISION_SOURCES, DecisionSource, Layer, PermissionMode, PolicyDecision,
    PolicyPort, PolicySnapshot, ProtectedPath, Rule, RuleEffect, SessionGrant, ToolRequest,
    WorkspaceTrust,
};
use hv_contracts::tools::footprint::RequestFootprint;
use serde_json::json;

fn request() -> ToolRequest {
    ToolRequest {
        tool: "shell".to_owned(),
        specifier: "rm -rf build".to_owned(),
        cwd: Some("/work/repo".to_owned()),
        risk_flags: vec![RiskFlag::Destructive],
        effect_class: Some(EffectClass::External),
        descriptor: None,
        footprint: RequestFootprint {
            writes: vec!["build".to_owned()],
            programs: vec!["rm".to_owned()],
            ..RequestFootprint::default()
        },
        arguments_digest: Some(format!("sha256:{}", "0".repeat(64))),
        provenance: Provenance::Model,
        human_only: false,
    }
}

/// A policy double that denies `rm` by a repository rule and asks for
/// everything else by the mode.
struct RuleDouble;

impl PolicyPort for RuleDouble {
    fn admit(&self, snapshot: &PolicySnapshot, request: &ToolRequest) -> Admission {
        if request
            .footprint
            .programs
            .iter()
            .any(|program| program.as_str() == "rm")
        {
            Admission {
                decision: PolicyDecision::Deny {
                    reason: "rm is denied".to_owned(),
                },
                source: DecisionSource::Rule {
                    id: "deny-rm".to_owned(),
                    layer: Layer::Repository,
                    effect: RuleEffect::Deny,
                },
                risk_flags: request.risk_flags.clone(),
                matched_rule: Some("deny-rm".to_owned()),
            }
        } else {
            Admission {
                decision: PolicyDecision::Ask {
                    reason: "commands need approval".to_owned(),
                },
                source: DecisionSource::Mode {
                    mode: snapshot.mode,
                },
                risk_flags: Vec::new(),
                matched_rule: None,
            }
        }
    }
}

#[test]
fn an_old_snapshot_decodes_with_nothing_added_and_untrusted() {
    let snapshot: PolicySnapshot =
        serde_json::from_value(json!({"mode": "default", "revision": 3})).unwrap();
    assert_eq!(snapshot, PolicySnapshot::new(PermissionMode::Default, 3));
    assert_eq!(snapshot.trust, WorkspaceTrust::Untrusted);
    assert!(snapshot.rules.is_empty() && snapshot.protected_paths.is_empty());
    assert!(snapshot.grants.is_empty());
    assert_eq!(snapshot.auto, AutoState::default());
    assert!(!snapshot.auto.enabled);
    assert!(snapshot.network_programs.is_empty() && snapshot.destructive_patterns.is_empty());
    assert!(
        serde_json::from_value::<PolicySnapshot>(json!({
            "mode": "default", "revision": 3, "rule_store": "planted"
        }))
        .is_err()
    );
}

#[test]
fn an_old_request_is_the_models_and_not_human_only() {
    let old: ToolRequest = serde_json::from_value(json!({
        "tool": "shell",
        "specifier": "cargo test",
        "cwd": null,
        "risk_flags": [],
    }))
    .unwrap();
    assert_eq!(old.provenance, Provenance::Model);
    assert_ne!(old.provenance, Provenance::default(), "never a person's");
    assert!(!old.human_only);
    assert_eq!(old.footprint, RequestFootprint::default());
    assert_eq!(old.arguments_digest, None);
    let full = request();
    let text = serde_json::to_string(&full).unwrap();
    assert_eq!(serde_json::from_str::<ToolRequest>(&text).unwrap(), full);
}

#[test]
fn a_full_snapshot_round_trips_and_grants_are_added_at_the_same_revision() {
    let mut snapshot = PolicySnapshot::new(PermissionMode::AcceptEdits, 9);
    snapshot.rules.push(Rule {
        tool: "shell".to_owned(),
        specifier: Some("git :*".to_owned()),
        effect: RuleEffect::Allow,
        layer: Layer::User,
        id: "allow-git".to_owned(),
    });
    snapshot.protected_paths.push(ProtectedPath {
        pattern: "$HYPER_HOME/keys".to_owned(),
        layer: Layer::Shipped,
    });
    snapshot.protected_paths.push(ProtectedPath {
        pattern: ".hyper".to_owned(),
        layer: Layer::Shipped,
    });
    snapshot.workspace_root = Some("/work/repo".to_owned());
    snapshot.hyper_home = Some("/home/a/.hyper".to_owned());
    snapshot.trust = WorkspaceTrust::Trusted;
    snapshot.mode_cap = Some(PermissionMode::Default);
    snapshot.auto = AutoState {
        enabled: true,
        consecutive_blocks: 1,
        total_blocks: 4,
        fallen_back: false,
        fallback_after_consecutive_blocks: 3,
        fallback_after_total_blocks: 20,
    };
    snapshot.network_programs = vec!["curl".to_owned()];
    snapshot.write_programs = vec!["tee".to_owned()];
    snapshot.destructive_patterns = vec!["rm -r*".to_owned()];
    snapshot.shell_interpreters = vec!["sh".to_owned()];
    snapshot.command_wrappers = vec!["sudo".to_owned()];
    snapshot.opaque_patterns = vec!["eval *".to_owned()];
    let text = serde_json::to_string(&snapshot).unwrap();
    assert_eq!(
        serde_json::from_str::<PolicySnapshot>(&text).unwrap(),
        snapshot
    );
    let grant = SessionGrant {
        tool: "shell".to_owned(),
        specifier: Some("cargo test".to_owned()),
        granted_at_unix_ms: 1_762_610_460_000,
        expires_at_unix_ms: 1_762_614_060_000,
        request: "req-1".to_owned(),
        answered_via: Some("desk".to_owned()),
    };
    let granted = snapshot.with_grants(std::slice::from_ref(&grant));
    assert_eq!(granted.grants, [grant]);
    assert_eq!(granted.revision, snapshot.revision);
    assert_eq!(
        PolicySnapshot {
            grants: Vec::new(),
            ..granted
        },
        snapshot
    );
}

#[test]
fn the_layer_words_are_the_registry_contract_value() {
    let words: Vec<&str> = Layer::ALL.iter().map(|layer| layer.wire()).collect();
    assert_eq!(words, list("layers", "values"));
    let effects: Vec<&str> = RuleEffect::ALL.iter().map(|effect| effect.wire()).collect();
    assert_eq!(effects, ["allow", "ask", "deny"]);
    let trust: Vec<&str> = WorkspaceTrust::ALL
        .iter()
        .map(|trust| trust.wire())
        .collect();
    assert_eq!(trust, ["trusted", "untrusted"]);
}

#[test]
fn decision_sources_have_their_words() {
    let sources = [
        DecisionSource::ProtectedFloor {
            pattern: ".git".to_owned(),
            layer: Layer::Shipped,
        },
        DecisionSource::Rule {
            id: "deny-rm".to_owned(),
            layer: Layer::Repository,
            effect: RuleEffect::Deny,
        },
        DecisionSource::Grant {
            request: "req-1".to_owned(),
        },
        DecisionSource::Mode {
            mode: PermissionMode::Plan,
        },
        DecisionSource::Trust {
            trust: WorkspaceTrust::Untrusted,
        },
        DecisionSource::Hook {
            id: "redact".to_owned(),
            class: HookClass::Security,
        },
        DecisionSource::Sandbox,
        DecisionSource::Opaque,
        DecisionSource::Approval {
            request: "req-2".to_owned(),
            answered_via: Some("phone".to_owned()),
        },
        DecisionSource::Expiry {
            request: "req-3".to_owned(),
        },
    ];
    let words: Vec<&str> = sources.iter().map(DecisionSource::word).collect();
    assert_eq!(words, DECISION_SOURCES);
    for source in sources {
        let value = serde_json::to_value(&source).unwrap();
        assert_eq!(value["kind"], source.word());
        assert_eq!(
            serde_json::from_value::<DecisionSource>(value).unwrap(),
            source
        );
    }
}

#[test]
fn decide_is_the_admissions_decision() {
    let snapshot = PolicySnapshot::new(PermissionMode::Default, 1);
    let policy = RuleDouble;
    let denied = request();
    let admission = policy.admit(&snapshot, &denied);
    assert_eq!(policy.decide(&snapshot, &denied), admission.decision);
    assert_eq!(admission.matched_rule.as_deref(), Some("deny-rm"));
    let asked = ToolRequest {
        footprint: RequestFootprint::default(),
        ..request()
    };
    let admission = policy.admit(&snapshot, &asked);
    assert_eq!(policy.decide(&snapshot, &asked), admission.decision);
    assert_eq!(
        admission.source,
        DecisionSource::Mode {
            mode: PermissionMode::Default
        }
    );
    let text = serde_json::to_string(&admission).unwrap();
    assert_eq!(serde_json::from_str::<Admission>(&text).unwrap(), admission);
    // The port is usable as a trait object, as the engine borrows it.
    let port: &dyn PolicyPort = &policy;
    assert_eq!(port.decide(&snapshot, &asked), admission.decision);
}

#[test]
fn a_session_grant_has_a_scope_ceiling_with_a_required_expiry() {
    let grant = SessionGrant {
        tool: "shell".to_owned(),
        specifier: Some("cargo test".to_owned()),
        granted_at_unix_ms: 1_762_610_460_000,
        expires_at_unix_ms: 1_762_614_060_000,
        request: "req-1".to_owned(),
        answered_via: None,
    };
    let text = serde_json::to_string(&grant).unwrap();
    assert_eq!(serde_json::from_str::<SessionGrant>(&text).unwrap(), grant);
    // A grant with no expiry would be an unbounded replay: it does not
    // decode.
    let unbounded = json!({
        "tool": "shell",
        "specifier": "cargo test",
        "granted_at_unix_ms": 1_762_610_460_000_u64,
        "request": "req-1",
        "answered_via": null,
    });
    let error = serde_json::from_value::<SessionGrant>(unbounded).unwrap_err();
    assert!(error.to_string().contains("expires_at_unix_ms"), "{error}");
    // It covers calls before its expiry, never at or after it.
    assert!(grant.is_current(grant.granted_at_unix_ms));
    assert!(grant.is_current(grant.expires_at_unix_ms - 1));
    assert!(!grant.is_current(grant.expires_at_unix_ms));
    assert!(!grant.is_current(grant.expires_at_unix_ms + 1));
}

#[test]
fn permission_modes_rank_in_the_registry_restrictiveness_order() {
    // `policy.permission_mode.order` at bw-tools `3f5742997d`, most
    // restrictive first. It is not the `values` order the variants follow.
    let order = [
        PermissionMode::Plan,
        PermissionMode::DontAsk,
        PermissionMode::Default,
        PermissionMode::AcceptEdits,
        PermissionMode::Auto,
        PermissionMode::BypassPermissions,
    ];
    let words: Vec<&str> = order.iter().map(|mode| mode.wire()).collect();
    assert_eq!(
        words,
        [
            "plan",
            "dontAsk",
            "default",
            "acceptEdits",
            "auto",
            "bypassPermissions"
        ]
    );
    let ranks: Vec<u8> = order.iter().map(|mode| mode.rank()).collect();
    assert_eq!(ranks, [0, 1, 2, 3, 4, 5]);
    // The rank is injective over every mode, so a clamp has one answer.
    let mut all: Vec<u8> = PermissionMode::ALL.iter().map(|mode| mode.rank()).collect();
    assert_eq!(all.len(), order.len());
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), PermissionMode::ALL.len());
    // The variant order differs: `default` is the first value but ranks
    // above `plan` and `dontAsk`, so a clamp by variant order would be wrong.
    assert_eq!(PermissionMode::ALL[0], PermissionMode::Default);
    assert!(PermissionMode::Default.rank() > PermissionMode::Plan.rank());
    assert!(PermissionMode::DontAsk.rank() < PermissionMode::Default.rank());
    assert!(PermissionMode::DontAsk.rank() < PermissionMode::Auto.rank());
    // The effective mode is the lower-ranked of the requested mode and the
    // cap, which is how `hv-policy` clamps.
    let effective = |requested: PermissionMode, cap: PermissionMode| {
        [requested, cap]
            .into_iter()
            .min_by_key(|mode| mode.rank())
            .unwrap()
    };
    assert_eq!(
        effective(PermissionMode::Plan, PermissionMode::Default),
        PermissionMode::Plan
    );
    assert_eq!(
        effective(PermissionMode::Auto, PermissionMode::DontAsk),
        PermissionMode::DontAsk
    );
    assert_eq!(
        effective(
            PermissionMode::BypassPermissions,
            PermissionMode::AcceptEdits
        ),
        PermissionMode::AcceptEdits
    );
}
