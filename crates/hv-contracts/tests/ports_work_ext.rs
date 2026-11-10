//! SPEC-TOOLS section 10.2, `ports_work_ext.rs`: the Work port's extensions
//! and the executor's conformance fixtures (sections 4.3 and 4.4; decision
//! D-T5; PRD RKT-SF-2).
//!
//! An attempt written before payloads (with its scope) still decodes and is
//! refused by the executor check, and one with no scope does not decode;
//! every payload and status round-trips; the fixtures under
//! `conformance/tools/` decode typed, re-encode byte for byte, carry the
//! digest of their payload, the effect digest of their resolved effect and
//! the footprint of their arguments, and use only the listed failure codes;
//! a changed effect or an approval bound to another effect is refused; only
//! a person's answer satisfies a `human_only` request; no attempt
//! carries a credential-shaped member. A reference Work ledger shows
//! the retry contract of hypervibe #135: an identical retry returns the
//! original attempt, a changed payload is conflicting and runs nothing, and
//! another scope reads as not found.

mod contract_values;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use contract_values::all_keys;
use hv_contracts::ident::{Generation, OperationId};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::identity::NativeSessionId;
use hv_contracts::ports::work::{
    ApprovalDecisionWord, ApprovalRef, AttemptControl, AttemptId, AttemptPayload, AttemptReceipt,
    AttemptSpec, AttemptStatus, CommissionId, CommissionView, FAILURE_CODES, Lookup,
    PayloadRefusal, WorkError, WorkPort, WorkScope,
};
use hv_contracts::tools::effect::{ExecutionContext, IsolationMechanism};
use hv_contracts::tools::footprint::RequestFootprint;
use hv_contracts::tools::native::{
    NativeBounds, NativeTool, ToolArguments, WriteArgs, text_digest,
};
use hv_contracts::tools::result::{ElicitationAnswer, ElicitationValue, McpElicitationRequest};
use hv_contracts::tools::secret::{SecretRef, SecretScope};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// One conformance fixture: an attempt the engine submits and the statuses
/// the engine accepts for it.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    spec: AttemptSpec,
    statuses: Vec<AttemptStatus>,
}

/// Bounds wide enough for every fixture: fixture values, not defaults.
fn wide() -> NativeBounds {
    NativeBounds {
        max_argument_bytes: 65_536,
        max_path_bytes: 4096,
        max_pattern_bytes: 4096,
        max_content_bytes: 65_536,
        max_command_bytes: 65_536,
        max_text_bytes: 4096,
        max_todo_items: 50,
        max_options: 32,
        max_list_items: 50,
    }
}

fn fixtures() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/tools");
    let mut files: Vec<(String, String)> = fs::read_dir(&dir)
        .expect("the conformance directory")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .map(|path| {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            (name, fs::read_to_string(&path).expect("a fixture"))
        })
        .collect();
    files.sort();
    files
}

/// The native tool and typed arguments of a payload, re-decoded from its
/// canonical form; `None` for an MCP or an opaque call.
fn native(payload: &AttemptPayload) -> Option<(NativeTool, ToolArguments)> {
    let value = serde_json::to_value(payload).unwrap();
    let tool = NativeTool::ALL
        .iter()
        .copied()
        .find(|tool| value["kind"] == tool_word(*tool))?;
    let body = serde_json::to_string(&value["body"]).unwrap();
    Some((tool, ToolArguments::decode(tool, &body, &wide()).unwrap()))
}

fn tool_word(tool: NativeTool) -> &'static str {
    tool.wire()
}

/// The fixture scope: a principal and the fixture native session id.
fn scope() -> WorkScope {
    WorkScope {
        principal: "owner".to_owned(),
        session: session("rk_01ARZ3NDEKTSV4RRFFQ69G5FAV"),
    }
}

/// A fixture native session id.
fn session(id: &str) -> NativeSessionId {
    NativeSessionId::parse(id).expect("a fixture native session id")
}

/// One fixture's attempt, by file name.
fn fixture_spec(name: &str) -> AttemptSpec {
    let (_, text) = fixtures()
        .into_iter()
        .find(|(file, _)| file == name)
        .unwrap_or_else(|| panic!("the fixture {name}"));
    serde_json::from_str::<Fixture>(&text).unwrap().spec
}

/// An attempt as the members before payloads wrote it, with the scope every
/// attempt now names.
fn old_spec() -> serde_json::Value {
    json!({
        "operation_id": "018f6b1e-7c3a-7d4e-9f00-0000000000aa",
        "scope": {"principal": "owner", "session": "rk_01ARZ3NDEKTSV4RRFFQ69G5FAV"},
        "generation": 2,
        "thread": "t-1",
        "turn": "turn-1",
        "call_id": "call-1",
        "tool": "shell",
        "command": "cargo test",
        "cwd": null,
    })
}

#[test]
fn the_fixtures_decode_typed_and_re_encode_byte_for_byte() {
    let fixtures = fixtures();
    let names: Vec<&str> = fixtures.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "apply_patch",
            "edit",
            "glob",
            "grep",
            "ls",
            "mcp",
            "read",
            "shell",
            "shell_input",
            "shell_poll",
            "shell_stop",
            "web_fetch",
            "write",
        ]
    );
    for (name, text) in &fixtures {
        let fixture: Fixture =
            serde_json::from_str(text).unwrap_or_else(|error| panic!("{name}: {error}"));
        let again = format!("{}\n", serde_json::to_string_pretty(&fixture).unwrap());
        assert_eq!(&again, text, "{name}: re-encoded");
    }
}

#[test]
fn each_fixture_carries_its_payloads_digest_and_its_arguments_footprint() {
    for (name, text) in fixtures() {
        let fixture: Fixture = serde_json::from_str(&text).unwrap();
        let spec = &fixture.spec;
        let payload = spec
            .verified_payload()
            .unwrap_or_else(|refusal| panic!("{name}: {refusal}"));
        assert_eq!(spec.scope, scope(), "{name}");
        let effect = spec
            .resolved_effect()
            .unwrap_or_else(|| panic!("{name}: the effect is recomputable"));
        assert_eq!(spec.effect_digest, Some(effect.effect_digest()), "{name}");
        if let Some(approval) = &spec.approval {
            assert_eq!(approval.effect_digest, spec.effect_digest, "{name}");
        }
        let kind = serde_json::to_value(payload).unwrap()["kind"].clone();
        assert_eq!(
            kind,
            name.as_str(),
            "{name}: the payload kind is the file name"
        );
        match native(payload) {
            Some((tool, arguments)) => {
                assert_eq!(spec.tool, tool_word(tool), "{name}");
                assert_eq!(
                    AttemptPayload::from_arguments(&arguments).as_ref(),
                    Some(payload),
                    "{name}: the engine builds this payload from these arguments"
                );
                assert_eq!(spec.arguments_digest, Some(arguments.digest()), "{name}");
                // Every footprint is the one this head derives, the
                // shell's included: opaque until the command parser
                // (`hv-policy`, E2) replaces it, when E2 re-blesses the
                // shell golden's footprint and effect digest.
                assert_eq!(
                    spec.footprint,
                    Some(RequestFootprint::of(&arguments)),
                    "{name}"
                );
            }
            None => {
                let AttemptPayload::Mcp { arguments, .. } = payload else {
                    panic!("{name}: a native, MCP or opaque payload");
                };
                assert_eq!(
                    spec.arguments_digest,
                    Some(hv_contracts::tools::native::text_digest(arguments))
                );
            }
        }
    }
}

#[test]
fn fixture_statuses_use_only_the_listed_failure_codes_and_one_settles() {
    for (name, text) in fixtures() {
        let fixture: Fixture = serde_json::from_str(&text).unwrap();
        assert!(
            fixture.statuses.iter().any(AttemptStatus::is_settled),
            "{name}: a settled status"
        );
        for status in &fixture.statuses {
            if let AttemptStatus::Failed { code, .. } = status {
                let code = code.as_deref().expect("a fixture failure names its code");
                assert!(FAILURE_CODES.contains(&code), "{name}: {code}");
            }
        }
    }
    let mut unique = FAILURE_CODES.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), FAILURE_CODES.len());
    // SPEC-TOOLS section 4.4's seventeen, then the E1 failure-code
    // decision's two, then Reactor's ops-economics-10 decision.
    assert_eq!(FAILURE_CODES.len(), 20);
    assert_eq!(
        &FAILURE_CODES[17..],
        ["preimage_mismatch", "not_text", "io_failed"]
    );
}

#[test]
fn the_goldens_show_the_added_failure_codes() {
    let shown = |code: &str| -> Vec<String> {
        fixtures()
            .into_iter()
            .filter(|(_, text)| {
                let fixture: Fixture = serde_json::from_str(text).unwrap();
                fixture.statuses.iter().any(|status| {
                    matches!(status, AttemptStatus::Failed { code: Some(c), .. } if c == code)
                })
            })
            .map(|(name, _)| name)
            .collect()
    };
    assert_eq!(shown("preimage_mismatch"), ["edit", "write"]);
    assert_eq!(shown("not_text"), ["apply_patch", "edit"]);
    assert_eq!(
        shown("io_failed"),
        [
            "apply_patch",
            "edit",
            "glob",
            "grep",
            "ls",
            "read",
            "shell",
            "write"
        ]
    );
    // Each pure read shows a missing path.
    assert_eq!(shown("path_not_found"), ["glob", "grep", "ls", "read"]);
}

#[test]
fn no_attempt_carries_a_credential_shaped_member() {
    const CREDENTIAL: &[&str] = &[
        "token",
        "key",
        "secret",
        "authorization",
        "base_url",
        "header",
    ];
    let mut checked = 0;
    for (name, text) in fixtures() {
        let fixture: Fixture = serde_json::from_str(&text).unwrap();
        let keys = all_keys(&serde_json::to_value(fixture.spec).unwrap());
        for key in &keys {
            let lower = key.to_lowercase();
            assert!(
                !CREDENTIAL.iter().any(|word| lower.contains(word)),
                "{name}: {key}"
            );
        }
        checked += keys.len();
    }
    assert!(checked > 100, "the scan read the fixtures' members");
    // The detector sees a planted member.
    let mut planted = old_spec();
    planted["api_key"] = json!("planted");
    assert!(
        all_keys(&planted)
            .iter()
            .any(|key| CREDENTIAL.iter().any(|word| key.contains(word)))
    );
}

#[test]
fn an_attempt_written_before_payloads_decodes_and_is_refused_by_the_executor_check() {
    let spec: AttemptSpec = serde_json::from_value(old_spec()).unwrap();
    assert_eq!(spec.payload, None);
    assert_eq!(spec.footprint, None);
    assert_eq!(spec.arguments_digest, None);
    assert_eq!(spec.context, None);
    assert!(spec.env_refs.is_empty() && spec.credential_refs.is_empty());
    assert_eq!(spec.effect_digest, None);
    assert_eq!(spec.resolved_effect(), None);
    assert_eq!(spec.approval, None);
    assert_eq!(spec.verified_payload(), Err(PayloadRefusal::Missing));
    assert_eq!(PayloadRefusal::Missing.reason(), "payload_missing");
    assert_eq!(
        PayloadRefusal::DigestMismatch.to_string(),
        "arguments_digest_mismatch"
    );
    assert_eq!(
        PayloadRefusal::EffectDigestMismatch.reason(),
        PayloadRefusal::EffectDigestMismatch.to_string()
    );
    assert_eq!(
        PayloadRefusal::EffectDigestMismatch.reason(),
        "effect_digest_mismatch"
    );
}

#[test]
fn an_attempt_with_no_scope_does_not_decode() {
    // The scope is required: with no scope an operation could be neither
    // looked up nor told apart from another caller's.
    let mut unscoped = old_spec();
    unscoped.as_object_mut().unwrap().remove("scope");
    let error = serde_json::from_value::<AttemptSpec>(unscoped).unwrap_err();
    assert!(error.to_string().contains("scope"), "{error}");
    // The scope is closed: no generation or branch member joins it.
    let mut widened = old_spec();
    widened["scope"]["generation"] = json!(2);
    assert!(serde_json::from_value::<AttemptSpec>(widened).is_err());
}

#[test]
fn an_approval_reference_written_before_the_binding_members_decodes() {
    let old: ApprovalRef = serde_json::from_value(json!({
        "request": "req-1", "revision": 1, "decision": "allow_once"
    }))
    .unwrap();
    assert_eq!(old.effect_digest, None);
    assert_eq!(old.policy_revision, None);
    assert_eq!(old.expires_at_unix_ms, None);
    assert_eq!(old.approver, None);
    assert!(!old.satisfies_human_only(), "no approver is no person");
}

/// An approval of `decision` answered by `approver`.
fn approval_by(approver: Option<PrincipalRef>, decision: ApprovalDecisionWord) -> ApprovalRef {
    ApprovalRef {
        request: "req-1".to_owned(),
        revision: 1,
        decision,
        answered_via: Some("desk".to_owned()),
        principal: Some("owner".to_owned()),
        approver,
        effect_digest: None,
        policy_revision: Some(1),
        expires_at_unix_ms: Some(1_762_611_060_000),
    }
}

#[test]
fn only_a_persons_answer_satisfies_human_only() {
    let principal = |kind| PrincipalRef::new(kind, "lanes/hypervibe/rocket", "org-1").unwrap();
    for kind in PrincipalKind::ALL {
        // The ruling judges the approver: a person's answer admits the one
        // call it answers, allow_once or allow_always alike, and no other
        // principal's does. The grant an allow_always answer creates never
        // satisfies a later human_only request (it names no approver; see
        // `ports_policy_ext`).
        for decision in ApprovalDecisionWord::ALL {
            let answer = approval_by(Some(principal(kind)), *decision);
            assert_eq!(
                answer.satisfies_human_only(),
                kind == PrincipalKind::Person,
                "{kind} {decision}"
            );
        }
    }
    // The display name is never read: no approver is no person.
    let unnamed = approval_by(None, ApprovalDecisionWord::AllowOnce);
    assert_eq!(unnamed.principal.as_deref(), Some("owner"));
    assert!(!unnamed.satisfies_human_only());
    // The approver round-trips as a principal reference and refuses a
    // planted member.
    let person = approval_by(
        Some(principal(PrincipalKind::Person)),
        ApprovalDecisionWord::AllowOnce,
    );
    let value = serde_json::to_value(&person).unwrap();
    assert_eq!(
        value["approver"],
        json!({"kind": "person", "id": "lanes/hypervibe/rocket", "org": "org-1"})
    );
    assert_eq!(
        serde_json::from_value::<ApprovalRef>(value.clone()).unwrap(),
        person
    );
    let mut planted = value;
    planted["approver"]["delegated_by"] = json!("planted");
    assert!(serde_json::from_value::<ApprovalRef>(planted).is_err());
}

#[test]
fn the_shell_fixtures_approval_is_a_persons() {
    let approval = fixture_spec("shell")
        .approval
        .expect("the shell is approved");
    let approver = approval.approver.as_ref().expect("the approver is named");
    assert_eq!(approver.kind, PrincipalKind::Person);
    assert!(approval.satisfies_human_only());
}

#[test]
fn a_changed_effect_or_an_approval_for_another_effect_is_refused() {
    let admitted = fixture_spec("shell");
    assert!(admitted.verified_payload().is_ok());
    assert!(admitted.approval.as_ref().unwrap().effect_digest.is_some());

    // The working directory changed after the decision.
    let mut moved = admitted.clone();
    moved.cwd = Some("/".to_owned());
    assert_eq!(
        moved.verified_payload(),
        Err(PayloadRefusal::EffectDigestMismatch)
    );
    // The declared context changed.
    let mut widened = admitted.clone();
    widened.context = Some(ExecutionContext {
        workspace_root: "/".to_owned(),
        isolation: IsolationMechanism::None,
    });
    assert_eq!(
        widened.verified_payload(),
        Err(PayloadRefusal::EffectDigestMismatch)
    );
    // A credential reference was added.
    let mut credentialed = admitted.clone();
    credentialed.credential_refs =
        vec![SecretRef::new(SecretScope::Fleet, None, "vault.deploy").unwrap()];
    assert_eq!(
        credentialed.verified_payload(),
        Err(PayloadRefusal::EffectDigestMismatch)
    );
    // The digest was dropped while the effect is recomputable.
    let mut unbound = admitted.clone();
    unbound.effect_digest = None;
    assert_eq!(
        unbound.verified_payload(),
        Err(PayloadRefusal::EffectDigestMismatch)
    );
    // A digest is named while the effect is not recomputable.
    let mut unverifiable = admitted.clone();
    unverifiable.context = None;
    assert_eq!(unverifiable.resolved_effect(), None);
    assert_eq!(
        unverifiable.verified_payload(),
        Err(PayloadRefusal::EffectDigestMismatch)
    );
    // The effect and its digest were both rewritten, so they agree, but the
    // approval bound the original effect.
    let mut rewritten = moved.clone();
    rewritten.effect_digest = rewritten.resolved_effect().map(|e| e.effect_digest());
    assert_ne!(rewritten.effect_digest, admitted.effect_digest);
    assert_eq!(
        rewritten.verified_payload(),
        Err(PayloadRefusal::EffectDigestMismatch)
    );
    // Without the approval's binding the same attempt verifies: the
    // refusal above is the binding's.
    let mut rebound = rewritten.clone();
    rebound.approval.as_mut().unwrap().effect_digest = None;
    assert!(rebound.verified_payload().is_ok());
}

#[test]
fn a_payload_changed_after_admission_is_refused() {
    let write = WriteArgs {
        path: "notes.txt".to_owned(),
        content: "hello\n".to_owned(),
    };
    let admitted = ToolArguments::Write(write.clone()).digest();
    let mut spec = AttemptSpec {
        operation_id: OperationId::new("018f6b1e-7c3a-7d4e-9f00-0000000000ab").unwrap(),
        scope: scope(),
        generation: Generation(1),
        thread: "t-1".to_owned(),
        turn: "turn-1".to_owned(),
        call_id: "call-1".to_owned(),
        tool: "write".to_owned(),
        command: "write notes.txt".to_owned(),
        cwd: None,
        descriptor: None,
        payload: Some(AttemptPayload::Write(write.clone())),
        footprint: None,
        arguments_digest: Some(admitted),
        context: None,
        env_refs: Vec::new(),
        credential_refs: Vec::new(),
        effect_digest: None,
        approval: Some(ApprovalRef {
            request: "req-1".to_owned(),
            revision: 2,
            decision: ApprovalDecisionWord::AllowAlways,
            answered_via: None,
            principal: Some("christian".to_owned()),
            approver: Some(PrincipalRef::new(PrincipalKind::Person, "christian", "org-1").unwrap()),
            effect_digest: None,
            policy_revision: Some(4),
            expires_at_unix_ms: Some(1_762_611_060_000),
        }),
        policy_revision: Some(4),
        inline_output_max_bytes: Some(65_536),
    };
    assert!(spec.verified_payload().is_ok());
    spec.payload = Some(AttemptPayload::Write(WriteArgs {
        path: ".git/config".to_owned(),
        ..write
    }));
    assert_eq!(spec.verified_payload(), Err(PayloadRefusal::DigestMismatch));
    spec.arguments_digest = None;
    assert_eq!(spec.verified_payload(), Err(PayloadRefusal::DigestMismatch));
    let text = serde_json::to_string(&spec).unwrap();
    assert_eq!(serde_json::from_str::<AttemptSpec>(&text).unwrap(), spec);
}

#[test]
fn an_opaque_payload_digests_its_raw_text() {
    let payload = AttemptPayload::Opaque {
        tool: "plugin.thing".to_owned(),
        arguments: "{\"x\": 1}".to_owned(),
    };
    assert_eq!(
        payload.arguments_digest(),
        hv_contracts::tools::native::text_digest("{\"x\": 1}")
    );
    let text = serde_json::to_string(&payload).unwrap();
    assert_eq!(
        serde_json::from_str::<AttemptPayload>(&text).unwrap(),
        payload
    );
    assert_eq!(serde_json::to_value(payload).unwrap()["kind"], "opaque");
}

#[test]
fn old_statuses_decode_and_new_ones_round_trip() {
    let old: AttemptStatus = serde_json::from_value(json!({"completed": {
        "exit_code": 0, "output": "ok", "truncated": false, "duration_ms": 1
    }}))
    .unwrap();
    assert_eq!(
        old,
        AttemptStatus::Completed {
            exit_code: 0,
            output: "ok".to_owned(),
            truncated: false,
            duration_ms: 1,
            structured: None,
            artifact: None,
            preimage: None,
            postimage: None,
        }
    );
    let failed: AttemptStatus =
        serde_json::from_value(json!({"failed": {"reason": "container lost"}})).unwrap();
    assert_eq!(
        failed,
        AttemptStatus::Failed {
            reason: "container lost".to_owned(),
            code: None,
        }
    );
    let waiting = AttemptStatus::AwaitingInput(McpElicitationRequest {
        server: "issues".to_owned(),
        message: "Which project?".to_owned(),
        fields: Vec::new(),
    });
    assert!(!waiting.is_settled());
    let text = serde_json::to_string(&waiting).unwrap();
    assert_eq!(
        serde_json::from_str::<AttemptStatus>(&text).unwrap(),
        waiting
    );
}

#[test]
fn an_elicitation_answer_is_a_control_and_never_shows_its_values() {
    let answer = AttemptControl::Answer(ElicitationAnswer::Accept {
        values: vec![ElicitationValue {
            name: "token".to_owned(),
            value: "s3cr3t-value".to_owned(),
        }],
    });
    let text = serde_json::to_string(&answer).unwrap();
    assert_eq!(
        serde_json::from_str::<AttemptControl>(&text).unwrap(),
        answer
    );
    assert!(!format!("{answer:?}").contains("s3cr3t-value"));
    assert_eq!(
        serde_json::to_value(AttemptControl::Cancel).unwrap(),
        json!("cancel")
    );
    assert_eq!(
        serde_json::to_value(ElicitationAnswer::Cancel).unwrap(),
        json!({"kind": "cancel"})
    );
}

/// A reference Work ledger: the retry and lookup contract of hypervibe #135
/// over the executor check, as a Work owner implements it. It keys each
/// operation by its scope and id and keeps the digests it verified.
#[derive(Default)]
struct Ledger {
    commissions: BTreeMap<(WorkScope, CommissionId), CommissionView>,
    operations: BTreeMap<(WorkScope, OperationId), (AttemptReceipt, AttemptId)>,
    ran: Vec<AttemptSpec>,
}

impl WorkPort for Ledger {
    fn submit(&mut self, spec: AttemptSpec) -> Result<AttemptId, WorkError> {
        if self
            .operations
            .keys()
            .any(|(scope, id)| *id == spec.operation_id && *scope != spec.scope)
        {
            return Err(WorkError::NotFound);
        }
        spec.verified_payload()
            .map_err(|refusal| WorkError::Refused {
                reason: refusal.reason().to_owned(),
            })?;
        let receipt = AttemptReceipt {
            arguments_digest: spec.arguments_digest.clone(),
            effect_digest: spec.effect_digest.clone(),
            isolation: spec
                .context
                .as_ref()
                .map_or(IsolationMechanism::None, |context| context.isolation),
            // The references, never a value; no lease is granted here.
            env_refs: spec.env_refs.clone(),
            credential_refs: spec.credential_refs.clone(),
            lease_id: None,
        };
        let key = (spec.scope.clone(), spec.operation_id.clone());
        if let Some((held, attempt)) = self.operations.get(&key) {
            let same = held.arguments_digest == receipt.arguments_digest
                && held.effect_digest == receipt.effect_digest;
            return if same {
                Ok(attempt.clone())
            } else {
                Err(WorkError::Conflicting)
            };
        }
        self.ran.push(spec);
        let attempt = AttemptId(format!("w-{}", self.ran.len()));
        self.operations.insert(key, (receipt, attempt.clone()));
        Ok(attempt)
    }

    fn lookup(&mut self, scope: &WorkScope, operation: &OperationId) -> Result<Lookup, WorkError> {
        let (receipt, attempt) = self
            .operations
            .get(&(scope.clone(), operation.clone()))
            .ok_or(WorkError::NotFound)?;
        Ok(Lookup::Admitted {
            attempt: attempt.clone(),
            receipt: receipt.clone(),
        })
    }

    fn commission(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
    ) -> Result<Option<CommissionView>, WorkError> {
        self.commissions
            .get(&(scope.clone(), commission.clone()))
            .cloned()
            .map(Some)
            .ok_or(WorkError::NotFound)
    }

    fn control(&mut self, _: &AttemptId, _: AttemptControl) -> Result<(), WorkError> {
        Err(WorkError::NotFound)
    }

    fn status(&mut self, _: &AttemptId) -> Result<AttemptStatus, WorkError> {
        Err(WorkError::NotFound)
    }
}

/// The retry contract any Work owner meets, run against `work` with an
/// admitted attempt and the same operation with a changed payload.
fn the_retry_contract(work: &mut dyn WorkPort, spec: &AttemptSpec, changed: &AttemptSpec) {
    assert_eq!(spec.operation_id, changed.operation_id);
    assert_eq!(spec.scope, changed.scope);
    let first = work.submit(spec.clone()).expect("admitted");
    // An identical retry returns the original attempt, under any generation:
    // the scope never includes it.
    let mut later = spec.clone();
    later.generation = Generation(spec.generation.0 + 1);
    assert_eq!(work.submit(later), Ok(first.clone()));
    // A changed payload under the same operation id is conflicting.
    assert_eq!(work.submit(changed.clone()), Err(WorkError::Conflicting));
    // Lookup answers for the operation id before the caller holds the
    // attempt id, with the digests of the original.
    match work.lookup(&spec.scope, &spec.operation_id) {
        Ok(Lookup::Admitted { attempt, receipt }) => {
            assert_eq!(attempt, first);
            assert_eq!(receipt.arguments_digest, spec.arguments_digest);
            assert_eq!(receipt.effect_digest, spec.effect_digest);
        }
        other => panic!("expected the original admission, got {other:?}"),
    }
    // Another principal, or another session, reads as not found for both
    // the lookup and a submission, and sees nothing of the record.
    for other in [
        WorkScope {
            principal: "someone-else".to_owned(),
            ..spec.scope.clone()
        },
        WorkScope {
            session: session("rk_01ARZ3NDEKTSV4RRFFQ69G5FAW"),
            ..spec.scope.clone()
        },
    ] {
        assert_eq!(
            work.lookup(&other, &spec.operation_id),
            Err(WorkError::NotFound)
        );
        let intruder = AttemptSpec {
            scope: other,
            ..spec.clone()
        };
        assert_eq!(work.submit(intruder), Err(WorkError::NotFound));
    }
}

#[test]
fn submission_is_idempotent_by_the_scoped_operation_and_its_payload() {
    let spec = fixture_spec("write");
    // An honest changed retry: new content, both digests recomputed, so the
    // executor check alone would pass it.
    let mut changed = spec.clone();
    changed.payload = Some(AttemptPayload::Write(WriteArgs {
        path: "notes.txt".to_owned(),
        content: "changed\n".to_owned(),
    }));
    changed.arguments_digest = changed
        .payload
        .as_ref()
        .map(AttemptPayload::arguments_digest);
    changed.effect_digest = changed.resolved_effect().map(|e| e.effect_digest());
    assert!(changed.verified_payload().is_ok());
    assert_ne!(changed.arguments_digest, spec.arguments_digest);

    let mut work = Ledger::default();
    the_retry_contract(&mut work, &spec, &changed);
    assert_eq!(
        work.ran,
        std::slice::from_ref(&spec),
        "the attempt ran once"
    );

    // A retry that changes only the effect (the working directory) is a
    // changed payload too.
    let mut moved = spec.clone();
    moved.cwd = Some("docs".to_owned());
    moved.effect_digest = moved.resolved_effect().map(|e| e.effect_digest());
    assert_eq!(moved.arguments_digest, spec.arguments_digest);
    assert_eq!(work.submit(moved), Err(WorkError::Conflicting));
    // A forged payload (changed without its digest) never reaches the
    // ledger: the executor check refuses it first.
    let mut forged = spec.clone();
    forged.payload = changed.payload.clone();
    assert_eq!(
        work.submit(forged),
        Err(WorkError::Refused {
            reason: "arguments_digest_mismatch".to_owned()
        })
    );
    assert_eq!(work.ran.len(), 1);
}

#[test]
fn lookup_outcomes_and_the_receipt_round_trip() {
    let outcomes = [
        Lookup::Admitted {
            attempt: AttemptId("w-1".to_owned()),
            receipt: AttemptReceipt {
                arguments_digest: Some(text_digest("{}")),
                effect_digest: None,
                isolation: IsolationMechanism::None,
                env_refs: Vec::new(),
                credential_refs: vec![
                    SecretRef::new(SecretScope::Workspace, Some("ws-1"), "mcp.issues").unwrap(),
                ],
                lease_id: None,
            },
        },
        Lookup::Refused {
            reason: "no capacity".to_owned(),
        },
        Lookup::Pending,
        Lookup::Conflicting,
        Lookup::Indeterminate,
    ];
    let words: Vec<String> = outcomes.iter().map(contract_values::variant_name).collect();
    assert_eq!(
        words,
        [
            "admitted",
            "refused",
            "pending",
            "conflicting",
            "indeterminate"
        ]
    );
    for outcome in outcomes {
        let text = serde_json::to_string(&outcome).unwrap();
        assert_eq!(serde_json::from_str::<Lookup>(&text).unwrap(), outcome);
    }
    assert_eq!(
        serde_json::to_value(WorkError::Conflicting).unwrap(),
        json!("conflicting")
    );
    assert_eq!(WorkError::Conflicting.to_string(), "conflicting operation");
}

#[test]
fn commission_view_preserves_sealed_values_and_refuses_unknown_wire_members() {
    use hv_contracts::ports::work::{CommissionState, TaskSpec};

    let spec: TaskSpec = serde_json::from_str(include_str!(
        "fixtures/ports/work/commission/with_plan.json"
    ))
    .unwrap();
    let view = CommissionView {
        acceptance: spec.acceptance.clone(),
        spec,
        state: CommissionState::Admitted,
    };
    let value = serde_json::to_value(&view).unwrap();
    assert_eq!(value["state"], "admitted");
    assert_eq!(
        serde_json::from_value::<CommissionView>(value.clone()).unwrap(),
        view
    );
    for state in [CommissionState::Blocked, CommissionState::Closed] {
        let text = serde_json::to_string(&state).unwrap();
        assert_eq!(
            serde_json::from_str::<CommissionState>(&text).unwrap(),
            state
        );
    }
    for path in [
        vec![],
        vec!["spec"],
        vec!["acceptance"],
        vec!["spec", "acceptance"],
    ] {
        let mut invalid = value.clone();
        let mut target = &mut invalid;
        for key in path {
            target = &mut target[key];
        }
        target["unknown"] = json!(true);
        assert!(serde_json::from_value::<CommissionView>(invalid).is_err());
    }
    let mut invalid = value.clone();
    invalid["state"] = json!("reserving");
    assert!(serde_json::from_value::<CommissionView>(invalid).is_err());
    let mut invalid = value;
    invalid["spec"]["plan"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<CommissionView>(invalid).is_err());

    let scope = fixture_spec("write").scope;
    let id = CommissionId("commission-fixture".to_owned());
    let mut work = Ledger::default();
    work.commissions
        .insert((scope.clone(), id.clone()), view.clone());
    let before = work.commissions.clone();
    for _ in 0..2 {
        assert_eq!(work.commission(&scope, &id), Ok(Some(view.clone())));
    }
    assert_eq!(
        work.commission(&scope, &CommissionId("unknown".to_owned())),
        Err(WorkError::NotFound)
    );
    for foreign in [
        WorkScope {
            principal: "foreign".to_owned(),
            ..scope.clone()
        },
        WorkScope {
            session: session("rk_01ARZ3NDEKTSV4RRFFQ69G5FAW"),
            ..scope.clone()
        },
    ] {
        assert_eq!(work.commission(&foreign, &id), Err(WorkError::NotFound));
    }
    assert_eq!(work.commissions, before);
    assert!(work.operations.is_empty());
    assert!(work.ran.is_empty());
}
