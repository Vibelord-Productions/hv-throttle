//! SPEC-TOOLS section 10.2, `ports_policy_ext.rs`: the policy port's
//! extensions (section 5.1; decision D-T3; PRD RKT-SF-1, RKT-SF-4).
//!
//! A snapshot written before the extensions still decodes; a request must
//! carry its time, and one that names no provenance is the model's, never a
//! person's; a floor entry refuses reads only when it says so; the layer
//! words are the registry's; the decision sources have their words,
//! `grant_expired` included; `decide` is `admit`'s decision; a session grant
//! has a scope ceiling with a required expiry, and policy judges it against
//! the request's time; a `human_only` request needs a person's approval,
//! no grant satisfies it, and the refusal is a typed word of the policy
//! vocabulary; permission modes rank in the registry's restrictiveness
//! order, never in variant order (DECISIONS "E1 policy gaps from Reactor's
//! hv-policy draft (#189)").

mod contract_values;

use contract_values::list;
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::{RiskFlag, WireEnum};
use hv_contracts::ports::capability::EffectClass;
use hv_contracts::ports::hooks::HookClass;
use hv_contracts::ports::inference::Provenance;
use hv_contracts::ports::policy::{
    Admission, AutoState, DECISION_SOURCES, DecisionSource, Layer, PermissionMode, PolicyDecision,
    PolicyPort, PolicyRefusal, PolicySnapshot, ProtectedPath, REFUSAL_REASONS, Rule, RuleEffect,
    SessionGrant, ToolRequest, WorkspaceTrust,
};
use hv_contracts::ports::work::{ApprovalDecisionWord, ApprovalRef};
use hv_contracts::tools::footprint::RequestFootprint;
use serde_json::json;

/// The time every request below is admitted at, inside [`grant`]'s window.
const NOW: u64 = 1_762_612_000_000;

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
        now_unix_ms: NOW,
        approval: None,
        reach: None,
    }
}

/// A grant a person made for `shell(cargo test)`, current at [`NOW`].
fn grant() -> SessionGrant {
    SessionGrant {
        tool: "shell".to_owned(),
        specifier: Some("cargo test".to_owned()),
        granted_at_unix_ms: 1_762_610_460_000,
        expires_at_unix_ms: 1_762_614_060_000,
        request: "req-1".to_owned(),
        answered_via: Some("desk".to_owned()),
        scope: None,
    }
}

/// A `shell(cargo test)` request at `now`, which [`grant`] covers.
fn cargo_test(now: u64) -> ToolRequest {
    ToolRequest {
        specifier: "cargo test".to_owned(),
        risk_flags: Vec::new(),
        footprint: RequestFootprint::default(),
        now_unix_ms: now,
        ..request()
    }
}

/// An approval of `decision` for request `req-2`, answered by `approver`.
fn approval(approver: Option<PrincipalRef>, decision: ApprovalDecisionWord) -> ApprovalRef {
    ApprovalRef {
        request: "req-2".to_owned(),
        revision: 1,
        decision,
        answered_via: Some("phone".to_owned()),
        principal: Some("owner".to_owned()),
        approver,
        effect_digest: None,
        policy_revision: Some(1),
        expires_at_unix_ms: None,
    }
}

/// A principal of `kind`.
fn principal(kind: PrincipalKind) -> PrincipalRef {
    PrincipalRef::new(kind, "owner", "org-1").unwrap()
}

/// A policy double that judges grants and `human_only` as the contract
/// says `hv-policy` must: a `human_only` request is allowed only with an
/// approval that satisfies it, refused `human_only_requires_person` with
/// any other approval, and asked with none, whatever the grants say; any
/// other request is allowed by a matching grant while it is current at the
/// request's time, and an expired one is recorded as `grant_expired` while
/// the mode asks. It never filters the snapshot's grants first.
struct GrantDouble;

impl PolicyPort for GrantDouble {
    fn admit(&self, snapshot: &PolicySnapshot, request: &ToolRequest) -> Admission {
        let admission = |decision: PolicyDecision, source: DecisionSource| Admission {
            decision,
            source,
            risk_flags: request.risk_flags.clone(),
            matched_rule: None,
        };
        let ask = || PolicyDecision::Ask {
            reason: "a person answers".to_owned(),
        };
        let mode = DecisionSource::Mode {
            mode: snapshot.mode,
        };
        if request.human_only {
            let Some(approval) = &request.approval else {
                return admission(ask(), mode);
            };
            let source = DecisionSource::Approval {
                request: approval.request.clone(),
                answered_via: approval.answered_via.clone(),
            };
            return if approval.satisfies_human_only() {
                admission(PolicyDecision::Allow, source)
            } else {
                admission(
                    PolicyDecision::refused(PolicyRefusal::HumanOnlyRequiresPerson),
                    source,
                )
            };
        }
        let matching = snapshot.grants.iter().find(|grant| {
            grant.tool == request.tool
                && grant
                    .specifier
                    .as_deref()
                    .is_none_or(|specifier| specifier == request.specifier)
        });
        match matching {
            Some(grant) if grant.is_current(request.now_unix_ms) => admission(
                PolicyDecision::Allow,
                DecisionSource::Grant {
                    request: grant.request.clone(),
                },
            ),
            Some(grant) => admission(
                ask(),
                DecisionSource::GrantExpired {
                    request: grant.request.clone(),
                    expires_at_unix_ms: grant.expires_at_unix_ms,
                },
            ),
            None => admission(ask(), mode),
        }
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
        "now_unix_ms": NOW,
    }))
    .unwrap();
    assert_eq!(old.provenance, Provenance::Model);
    assert_ne!(old.provenance, Provenance::default(), "never a person's");
    assert!(!old.human_only);
    assert_eq!(old.footprint, RequestFootprint::default());
    assert_eq!(old.arguments_digest, None);
    assert_eq!(old.approval, None);
    assert_eq!(old.now_unix_ms, NOW);
    let full = request();
    let text = serde_json::to_string(&full).unwrap();
    assert_eq!(serde_json::from_str::<ToolRequest>(&text).unwrap(), full);
}

#[test]
fn a_request_without_its_time_does_not_decode() {
    // Policy judges every grant's expiry against the request's time, and
    // the engine does not pre-filter grants, so a request with no time
    // could not be judged: the member is required, never defaulted.
    let untimed = json!({
        "tool": "shell",
        "specifier": "cargo test",
        "cwd": null,
        "risk_flags": [],
    });
    let error = serde_json::from_value::<ToolRequest>(untimed).unwrap_err();
    assert!(error.to_string().contains("now_unix_ms"), "{error}");
    let mut value = serde_json::to_value(request()).unwrap();
    assert_eq!(value["now_unix_ms"], NOW);
    value.as_object_mut().unwrap().remove("now_unix_ms");
    assert!(serde_json::from_value::<ToolRequest>(value).is_err());
}

#[test]
fn a_floor_entry_refuses_reads_only_when_it_says_so() {
    // An entry written before the marker protects writes only.
    let old: ProtectedPath =
        serde_json::from_value(json!({"pattern": ".git", "layer": "shipped"})).unwrap();
    assert!(!old.read_protected);
    let keys = ProtectedPath {
        pattern: "$HYPER_HOME/keys".to_owned(),
        layer: Layer::Shipped,
        read_protected: true,
    };
    let value = serde_json::to_value(&keys).unwrap();
    assert_eq!(
        value,
        json!({"pattern": "$HYPER_HOME/keys", "layer": "shipped", "read_protected": true})
    );
    assert_eq!(
        serde_json::from_value::<ProtectedPath>(value).unwrap(),
        keys
    );
    // The marker is a boolean, and nothing else is admitted beside it.
    assert!(
        serde_json::from_value::<ProtectedPath>(json!({
            "pattern": ".git", "layer": "shipped", "read_protected": "reads"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ProtectedPath>(json!({
            "pattern": ".git", "layer": "shipped", "write_protected": false
        }))
        .is_err()
    );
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
        read_protected: true,
    });
    snapshot.protected_paths.push(ProtectedPath {
        pattern: ".hyper".to_owned(),
        layer: Layer::Shipped,
        read_protected: false,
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
        scope: None,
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
    // E1 drift guard: the new expiry source is immediately after the grant
    // source, before the mode fallback. The pinned Rocket! registry does not
    // yet carry this proposed policy list, so its local order is explicit.
    assert_eq!(
        DECISION_SOURCES,
        [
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
        ]
    );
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
        DecisionSource::GrantExpired {
            request: "req-1".to_owned(),
            expires_at_unix_ms: 1_762_614_060_000,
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
        scope: None,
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

#[test]
fn policy_judges_each_grants_expiry_at_the_requests_time() {
    let policy = GrantDouble;
    let grant = grant();
    let snapshot =
        PolicySnapshot::new(PermissionMode::Default, 2).with_grants(std::slice::from_ref(&grant));
    // Current: the grant allows, and the admission names it.
    let current = policy.admit(&snapshot, &cargo_test(grant.expires_at_unix_ms - 1));
    assert_eq!(current.decision, PolicyDecision::Allow);
    assert_eq!(
        current.source,
        DecisionSource::Grant {
            request: "req-1".to_owned()
        }
    );
    // At and after its expiry the same snapshot, unfiltered, gives the
    // mode's question, and the admission records the expired grant.
    for now in [grant.expires_at_unix_ms, grant.expires_at_unix_ms + 1] {
        let expired = policy.admit(&snapshot, &cargo_test(now));
        assert!(
            matches!(expired.decision, PolicyDecision::Ask { .. }),
            "{now}"
        );
        assert_eq!(
            expired.source,
            DecisionSource::GrantExpired {
                request: "req-1".to_owned(),
                expires_at_unix_ms: grant.expires_at_unix_ms,
            }
        );
        assert_eq!(expired.source.word(), "grant_expired");
    }
    // The source is journaled in its adjacently tagged wire form.
    let expired = policy.admit(&snapshot, &cargo_test(grant.expires_at_unix_ms));
    let value = serde_json::to_value(&expired.source).unwrap();
    assert_eq!(
        value,
        json!({
            "kind": "grant_expired",
            "body": {"request": "req-1", "expires_at_unix_ms": 1_762_614_060_000_u64}
        })
    );
    // With no grant at all the source is the mode, so the record above is
    // the expired grant's and not the default's.
    let bare = policy.admit(
        &PolicySnapshot::new(PermissionMode::Default, 2),
        &cargo_test(grant.expires_at_unix_ms),
    );
    assert_eq!(
        bare.source,
        DecisionSource::Mode {
            mode: PermissionMode::Default
        }
    );
}

#[test]
fn human_only_needs_a_persons_approval_and_no_grant_satisfies_it() {
    let policy = GrantDouble;
    let snapshot =
        PolicySnapshot::new(PermissionMode::BypassPermissions, 2).with_grants(&[grant()]);
    // The grant covers the call, so a request that is not human_only is
    // allowed by it: the legs below are human_only's, not a missing grant.
    let granted = policy.admit(&snapshot, &cargo_test(NOW));
    assert_eq!(granted.decision, PolicyDecision::Allow);
    let human_only = ToolRequest {
        human_only: true,
        ..cargo_test(NOW)
    };
    // No approval yet: a current grant and the most permissive mode still
    // only ask a person.
    let unanswered = policy.admit(&snapshot, &human_only);
    assert!(
        matches!(unanswered.decision, PolicyDecision::Ask { .. }),
        "{unanswered:?}"
    );
    // A person's answer admits it, allow_once or allow_always alike: the
    // ruling judges the approver. The grant an allow_always answer creates
    // is what never satisfies a later human_only request, as the
    // unanswered leg above shows with a current grant.
    for decision in [
        ApprovalDecisionWord::AllowOnce,
        ApprovalDecisionWord::AllowAlways,
    ] {
        let by_person = ToolRequest {
            approval: Some(approval(Some(principal(PrincipalKind::Person)), decision)),
            ..human_only.clone()
        };
        assert_eq!(
            policy.decide(&snapshot, &by_person),
            PolicyDecision::Allow,
            "{decision}"
        );
    }
    // Every other approval is refused with the typed word: another kind of
    // principal, or no approver.
    let mut refused = vec![
        approval(None, ApprovalDecisionWord::AllowOnce),
        approval(None, ApprovalDecisionWord::AllowAlways),
    ];
    for kind in [
        PrincipalKind::Device,
        PrincipalKind::Machine,
        PrincipalKind::LaneAgent,
    ] {
        for decision in [
            ApprovalDecisionWord::AllowOnce,
            ApprovalDecisionWord::AllowAlways,
        ] {
            refused.push(approval(Some(principal(kind)), decision));
        }
    }
    for answer in refused {
        let request = ToolRequest {
            approval: Some(answer.clone()),
            ..human_only.clone()
        };
        let decision = policy.decide(&snapshot, &request);
        assert_eq!(
            decision,
            PolicyDecision::Deny {
                reason: "human_only_requires_person".to_owned()
            },
            "{answer:?}"
        );
        assert_eq!(
            decision.refusal(),
            Some(PolicyRefusal::HumanOnlyRequiresPerson)
        );
    }
}

#[test]
fn the_refusal_reasons_are_a_typed_policy_vocabulary() {
    let words: Vec<&str> = PolicyRefusal::ALL
        .iter()
        .map(|refusal| refusal.wire())
        .collect();
    assert_eq!(words, REFUSAL_REASONS);
    assert_eq!(REFUSAL_REASONS, ["human_only_requires_person"]);
    for refusal in PolicyRefusal::ALL {
        let decision = PolicyDecision::refused(*refusal);
        assert_eq!(decision.refusal(), Some(*refusal));
        // The wire form is a plain refusal whose reason is the word, so a
        // receiver that knows no typed reasons still reads a refusal.
        let value = serde_json::to_value(&decision).unwrap();
        assert_eq!(value, json!({"deny": {"reason": refusal.wire()}}));
        assert_eq!(
            serde_json::from_value::<PolicyDecision>(value).unwrap(),
            decision
        );
        assert_eq!(
            serde_json::from_value::<PolicyRefusal>(json!(refusal.wire())).unwrap(),
            *refusal
        );
    }
    // Only the exact word is typed: free text, a prefix and the other
    // decisions are not.
    for reason in [
        "human only requires person",
        "human_only_requires_person: the approver is an agent",
        "rm is denied",
    ] {
        let decision = PolicyDecision::Deny {
            reason: reason.to_owned(),
        };
        assert_eq!(decision.refusal(), None, "{reason}");
    }
    assert_eq!(PolicyDecision::Allow.refusal(), None);
    assert_eq!(
        PolicyDecision::Ask {
            reason: "human_only_requires_person".to_owned()
        }
        .refusal(),
        None
    );
    assert!(serde_json::from_value::<PolicyRefusal>(json!("person_required")).is_err());
}
