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
//!
//! The same ledger holds commissions (E1b, agreed with hypervibe-service):
//! the verdict read and the five disposition refusals, `not_receiver`,
//! `candidate_mismatch`, `not_passed`, `decision_expired` and
//! `already_decided`, one test each, plus the identical repeat and the scope
//! rule. Each contract probe runs twice: against the reference ledger,
//! where it holds, and against a
//! ledger that drops the rule it names, where it must go red.

mod contract_values;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use contract_values::all_keys;
use hv_contracts::eval::{
    Disposition, EvidenceRef, Outcome, RejectCategory, RejectReason, Verdict,
};
use hv_contracts::ident::{Digest, Generation, Id, Name, OperationId, ShortText};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::checkout::GitObjectId;
use hv_contracts::ports::identity::NativeSessionId;
use hv_contracts::ports::work::{
    ApprovalDecisionWord, ApprovalRef, AttemptControl, AttemptId, AttemptPayload, AttemptReceipt,
    AttemptSpec, AttemptStatus, CandidateVerdict, CandidateVerdictFault, CommissionId,
    DispositionAdmission, DispositionRefusal, FAILURE_CODES, Lookup, PayloadRefusal, WorkError,
    WorkPort, WorkScope, admit_disposition,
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
/// operation by its scope and id and keeps the digests it verified. It also
/// holds commissions (E1b) and judges every disposition with
/// `admit_disposition`; `broken` switches one rule off, so each contract
/// probe below is shown to go red on an owner that drops its rule.
#[derive(Default)]
struct Ledger {
    operations: BTreeMap<(WorkScope, OperationId), (AttemptReceipt, AttemptId)>,
    ran: Vec<AttemptSpec>,
    commissions: BTreeMap<CommissionId, Held>,
    clock: OwnerClock,
    disposition_operations: Vec<DispositionOperation>,
    /// How many dispositions the ledger recorded.
    recorded: usize,
    broken: Option<Broken>,
}

/// The rule a sabotaged ledger drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Broken {
    /// It answers for a commission whatever scope asks.
    Scope,
    /// It does not know its own record again, and refuses the repeat.
    Repeat,
    /// It reads the clock again while answering an operation replay.
    ReplayClock,
    /// It loses the clock observation recorded with the operation.
    DecisionTime,
    /// It omits the derived deadline from the verdict read.
    Deadline,
    /// It expires a decision with no sealed timeout.
    NoTimeout,
    /// It records what this refusal should have refused.
    Refusal(DispositionRefusal),
}

/// An injected owner clock. No disposition argument supplies its time.
#[derive(Default)]
struct OwnerClock {
    now_unix_ms: u64,
    reads: usize,
}

impl OwnerClock {
    fn read(&mut self) -> u64 {
        self.reads += 1;
        self.now_unix_ms
    }
}

/// The committed operation's request, answer, and first live observation.
/// This port identifies an identical repeat by scope, commission, and payload.
struct DispositionOperation {
    scope: WorkScope,
    commission: CommissionId,
    disposition: Disposition,
    observed_at_unix_ms: u64,
}

struct Proposed {
    candidate: GitObjectId,
    verdict: Option<Verdict>,
    unverified_reason: Option<ShortText>,
    proposed_at_unix_ms: u64,
}

/// One commission the reference ledger holds.
struct Held {
    scope: WorkScope,
    receiver: PrincipalRef,
    /// Each proposed candidate, oldest first, with its verdict and the
    /// reason it is unverified.
    candidates: Vec<Proposed>,
    disposition: Option<Disposition>,
    /// Copied from the acceptance contract when admitted, never edited.
    decision_timeout_ms: Option<u64>,
    revision_of: Option<CommissionId>,
}

impl Held {
    fn current(&self) -> Option<CandidateVerdict> {
        let latest = self.candidates.last()?;
        Some(CandidateVerdict {
            candidate: latest.candidate.clone(),
            verdict: latest.verdict.clone(),
            unverified_reason: latest.unverified_reason.clone(),
            disposition: self.disposition.clone(),
            decision_deadline_unix_ms: self
                .decision_timeout_ms
                .map(|timeout| latest.proposed_at_unix_ms.saturating_add(timeout)),
            revision_of: self.revision_of.clone(),
        })
    }
}

impl Ledger {
    fn broken(rule: Broken) -> Ledger {
        Ledger {
            broken: Some(rule),
            ..Ledger::default()
        }
    }

    /// Open `id` in the fixture scope, naming `receiver`.
    fn open(&mut self, id: &str, receiver: PrincipalRef) -> CommissionId {
        self.open_with_timeout(id, receiver, None)
    }

    fn open_with_timeout(
        &mut self,
        id: &str,
        receiver: PrincipalRef,
        decision_timeout_ms: Option<u64>,
    ) -> CommissionId {
        let id = commission(id);
        let held = Held {
            scope: scope(),
            receiver,
            candidates: Vec::new(),
            disposition: None,
            decision_timeout_ms,
            revision_of: None,
        };
        assert!(self.commissions.insert(id.clone(), held).is_none());
        id
    }

    /// Propose `candidate` within `id`, with the verifier's verdict (or why
    /// there is none) on it; the record must keep the field rules.
    fn propose(
        &mut self,
        id: &CommissionId,
        candidate: &str,
        verdict: Option<Outcome>,
        unverified_reason: Option<&str>,
    ) {
        let held = self.commissions.get_mut(id).expect("an open commission");
        assert!(held.disposition.is_none(), "a decided commission");
        held.candidates.push(Proposed {
            candidate: oid(candidate),
            verdict: verdict.map(|outcome| verdict_on(candidate, outcome)),
            unverified_reason: unverified_reason.map(|text| ShortText::new(text).unwrap()),
            proposed_at_unix_ms: self.clock.read(),
        });
        held.current()
            .unwrap()
            .check()
            .expect("a well-formed record");
    }

    /// Open the rework of `of` under the new id `id`, after a rejection
    /// that asks for a revision.
    fn revise(&mut self, of: &CommissionId, id: &str) -> CommissionId {
        let old = &self.commissions[of];
        assert!(
            old.disposition
                .as_ref()
                .is_some_and(Disposition::asks_for_revision)
        );
        let held = Held {
            scope: old.scope.clone(),
            receiver: old.receiver.clone(),
            candidates: Vec::new(),
            disposition: None,
            decision_timeout_ms: old.decision_timeout_ms,
            revision_of: Some(of.clone()),
        };
        let id = commission(id);
        assert!(
            self.commissions.insert(id.clone(), held).is_none(),
            "a new id"
        );
        id
    }

    fn held(&mut self, scope: &WorkScope, id: &CommissionId) -> Result<&mut Held, WorkError> {
        let any_scope = self.broken == Some(Broken::Scope);
        self.commissions
            .get_mut(id)
            .filter(|held| any_scope || held.scope == *scope)
            .ok_or(WorkError::NotFound)
    }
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

    fn control(&mut self, _: &AttemptId, _: AttemptControl) -> Result<(), WorkError> {
        Err(WorkError::NotFound)
    }

    fn status(&mut self, _: &AttemptId) -> Result<AttemptStatus, WorkError> {
        Err(WorkError::NotFound)
    }

    fn verdict(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
    ) -> Result<Option<CandidateVerdict>, WorkError> {
        let mut current = self.held(scope, commission)?.current();
        if self.broken == Some(Broken::Deadline)
            && let Some(current) = &mut current
        {
            current.decision_deadline_unix_ms = None;
        }
        Ok(current)
    }

    fn record_disposition(
        &mut self,
        scope: &WorkScope,
        commission: &CommissionId,
        disposition: Disposition,
    ) -> Result<Disposition, WorkError> {
        let broken = self.broken;
        if let Some(original) = self.disposition_operations.iter().find(|original| {
            original.scope == *scope
                && original.commission == *commission
                && original.disposition == disposition
        }) {
            if broken == Some(Broken::Repeat) {
                return Err(WorkError::Disposition(DispositionRefusal::AlreadyDecided));
            }
            if broken == Some(Broken::ReplayClock) {
                self.clock.read();
            }
            return Ok(original.disposition.clone());
        }
        let observed_at_unix_ms = self.clock.read();
        let held = self.held(scope, commission)?;
        let current = held.current();
        let decision_expired = current
            .as_ref()
            .and_then(|current| current.decision_deadline_unix_ms)
            .is_some_and(|deadline| observed_at_unix_ms >= deadline)
            || (broken == Some(Broken::NoTimeout) && held.decision_timeout_ms.is_none());
        let judged = admit_disposition(
            current.as_ref(),
            &held.receiver,
            &scope.principal,
            &disposition,
            decision_expired,
        );
        let admission = match judged {
            Ok(DispositionAdmission::Repeat) if broken == Some(Broken::Repeat) => {
                return Err(WorkError::Disposition(DispositionRefusal::AlreadyDecided));
            }
            Ok(admission) => admission,
            Err(refusal) if broken == Some(Broken::Refusal(refusal)) => {
                DispositionAdmission::Record
            }
            Err(refusal) => return Err(WorkError::Disposition(refusal)),
        };
        if admission == DispositionAdmission::Record {
            held.disposition = Some(disposition.clone());
            self.disposition_operations.push(DispositionOperation {
                scope: scope.clone(),
                commission: commission.clone(),
                disposition,
                observed_at_unix_ms: if broken == Some(Broken::DecisionTime) {
                    0
                } else {
                    observed_at_unix_ms
                },
            });
            self.recorded += 1;
        }
        self.held(scope, commission)?
            .disposition
            .clone()
            .ok_or(WorkError::NotFound)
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

// Commissions, verdicts and dispositions (E1b) ------------------------------

/// One named change to a fixture.
type Mutate<T> = Box<dyn Fn(&mut T)>;

const BASE: &str = "1111111111111111111111111111111111111111";
const OLDER: &str = "2222222222222222222222222222222222222222";
const CANDIDATE: &str = "3333333333333333333333333333333333333333";
// Clock and sealed timeout fixture values, not product defaults.
const PROPOSED_AT_UNIX_MS: u64 = 1_000;
const DECISION_TIMEOUT_MS: u64 = 50;

fn oid(text: &str) -> GitObjectId {
    GitObjectId::parse(text).expect("a fixture object id")
}

fn commission(id: &str) -> CommissionId {
    CommissionId::new(id).expect("a fixture commission id")
}

fn principal(kind: PrincipalKind, id: &str, org: &str) -> PrincipalRef {
    PrincipalRef::new(kind, id, org).expect("a fixture principal")
}

/// The receiver every fixture commission names: the person the fixture
/// scope's principal is.
fn receiver() -> PrincipalRef {
    principal(PrincipalKind::Person, "owner", "personal")
}

/// A verifier's verdict on `candidate`, against the fixture base.
fn verdict_on(candidate: &str, outcome: Outcome) -> Verdict {
    Verdict {
        case: Id::new("case-1").unwrap(),
        outcome,
        candidate: oid(candidate),
        base: oid(BASE),
        verifier: principal(PrincipalKind::Machine, "reactor-node-1", "personal"),
        evidence: EvidenceRef {
            job: Id::new("job-1").unwrap(),
            attempt: Some(Id::new("attempt-1").unwrap()),
            worker: None,
            state: Name::new(outcome.as_str()).unwrap(),
            error_class: None,
            error_cause: None,
            exit_code: Some(i64::from(outcome != Outcome::Pass)),
            source_revision: Some(oid(candidate)),
            artifact: Some(
                Digest::new(
                    "sha256:035e1de2b6f993cd968104a287be4c15c2c2dab328c19188f479abc20ed02502",
                )
                .unwrap(),
            ),
        },
    }
}

fn accepted_by(by: &PrincipalRef, candidate: &str) -> Disposition {
    Disposition::Accepted {
        receiver: by.clone(),
        candidate: oid(candidate),
    }
}

fn rejected_by(by: &PrincipalRef, candidate: &str, category: RejectCategory) -> Disposition {
    Disposition::Rejected {
        receiver: by.clone(),
        candidate: oid(candidate),
        reason: RejectReason {
            category,
            text: None,
        },
    }
}

fn accepted(candidate: &str) -> Disposition {
    accepted_by(&receiver(), candidate)
}

fn rejected(candidate: &str, category: RejectCategory) -> Disposition {
    rejected_by(&receiver(), candidate, category)
}

fn refused(refusal: DispositionRefusal) -> Result<Disposition, WorkError> {
    Err(WorkError::Disposition(refusal))
}

/// `found` is `expected`, or the probe goes red naming `what`.
fn same<T: PartialEq + std::fmt::Debug>(what: &str, found: T, expected: T) -> Result<(), String> {
    if found == expected {
        Ok(())
    } else {
        Err(format!("{what}: expected {expected:?}, found {found:?}"))
    }
}

/// Record `disposition` for `id` from the fixture scope.
fn record(
    work: &mut Ledger,
    id: &CommissionId,
    disposition: Disposition,
) -> Result<Disposition, WorkError> {
    work.record_disposition(&scope(), id, disposition)
}

/// The current candidate's record of `id`, read from the fixture scope.
fn read(work: &mut Ledger, id: &CommissionId) -> Result<CandidateVerdict, String> {
    match work.verdict(&scope(), id) {
        Ok(Some(record)) => Ok(record),
        other => Err(format!("expected a current candidate, found {other:?}")),
    }
}

/// `not_receiver`: another kind, another id or only another organization
/// than the named receiver is refused, and so is the exact receiver
/// through a scope whose principal is not that receiver; nothing is
/// recorded. Beside them, the named receiver from its own scope records.
fn probe_not_receiver(work: &mut Ledger) -> Result<(), String> {
    let id = work.open("c-receiver", receiver());
    work.propose(&id, CANDIDATE, Some(Outcome::Pass), None);
    let impostors = [
        principal(PrincipalKind::LaneAgent, "owner", "personal"),
        principal(PrincipalKind::Person, "someone-else", "personal"),
        principal(PrincipalKind::Person, "owner", "another-org"),
    ];
    for impostor in &impostors {
        for disposition in [
            accepted_by(impostor, CANDIDATE),
            rejected_by(impostor, CANDIDATE, RejectCategory::Incorrect),
        ] {
            same(
                &format!("a disposition by {impostor}"),
                record(work, &id, disposition),
                refused(DispositionRefusal::NotReceiver),
            )?;
        }
    }
    let reviewer = principal(PrincipalKind::Person, "reviewer", "personal");
    let theirs = work.open("c-reviewer", reviewer.clone());
    work.propose(&theirs, CANDIDATE, Some(Outcome::Pass), None);
    same(
        "the named receiver through another principal's scope",
        record(work, &theirs, accepted_by(&reviewer, CANDIDATE)),
        refused(DispositionRefusal::NotReceiver),
    )?;
    same("dispositions recorded", work.recorded, 0)?;
    same("the disposition", read(work, &id)?.disposition, None)?;
    same(
        "the named receiver",
        record(work, &id, accepted(CANDIDATE)),
        Ok(accepted(CANDIDATE)),
    )
}

/// `candidate_mismatch`: before the first candidate, and for an older or an
/// unknown candidate once a newer one is current. Beside them, the current
/// candidate records.
fn probe_candidate_mismatch(work: &mut Ledger) -> Result<(), String> {
    let id = work.open("c-candidate", receiver());
    same("no candidate yet", work.verdict(&scope(), &id), Ok(None))?;
    same(
        "a disposition before the first candidate",
        record(work, &id, rejected(CANDIDATE, RejectCategory::Other)),
        refused(DispositionRefusal::CandidateMismatch),
    )?;
    work.propose(&id, OLDER, Some(Outcome::Pass), None);
    work.propose(&id, CANDIDATE, Some(Outcome::Pass), None);
    same(
        "the current candidate is the latest proposed",
        read(work, &id)?.candidate,
        oid(CANDIDATE),
    )?;
    for disposition in [
        accepted(OLDER),
        rejected(OLDER, RejectCategory::Incorrect),
        accepted(BASE),
    ] {
        same(
            "a disposition of another candidate",
            record(work, &id, disposition),
            refused(DispositionRefusal::CandidateMismatch),
        )?;
    }
    same("dispositions recorded", work.recorded, 0)?;
    same(
        "the current candidate",
        record(work, &id, accepted(CANDIDATE)),
        Ok(accepted(CANDIDATE)),
    )
}

/// `not_passed`: an acceptance without a pass, whether the check has not
/// run, failed, was inconclusive or erred; a rejection is allowed whatever
/// the verdict. Beside them, a pass accepts.
fn probe_not_passed(work: &mut Ledger) -> Result<(), String> {
    let unverified = [
        (None, Some("the check has not run")),
        (Some(Outcome::Fail), None),
        (Some(Outcome::Inconclusive), Some("the time budget ran out")),
        (Some(Outcome::Error), None),
    ];
    for (n, (verdict, reason)) in unverified.into_iter().enumerate() {
        let id = work.open(&format!("c-unverified-{n}"), receiver());
        work.propose(&id, CANDIDATE, verdict, reason);
        same(
            "accept is available",
            read(work, &id)?.admits_acceptance(),
            false,
        )?;
        same(
            &format!("an acceptance on {verdict:?}"),
            record(work, &id, accepted(CANDIDATE)),
            refused(DispositionRefusal::NotPassed),
        )?;
        let rejection = rejected(CANDIDATE, RejectCategory::InsufficientEvidence);
        same(
            &format!("a rejection on {verdict:?}"),
            record(work, &id, rejection.clone()),
            Ok(rejection),
        )?;
    }
    let id = work.open("c-pass", receiver());
    work.propose(&id, CANDIDATE, Some(Outcome::Pass), None);
    same(
        "accept is available",
        read(work, &id)?.admits_acceptance(),
        true,
    )?;
    same(
        "an acceptance on a pass",
        record(work, &id, accepted(CANDIDATE)),
        Ok(accepted(CANDIDATE)),
    )
}

/// `decision_expired`: a timeout records no decision and changes no
/// verdict. A new answer is stale even on a pass, or when already decided;
/// scope, receiver and candidate checks still come first. A repeat only
/// reads the disposition already committed.
fn probe_decision_expired(work: &mut Ledger) -> Result<(), String> {
    for (n, outcome) in [
        None,
        Some(Outcome::Pass),
        Some(Outcome::Fail),
        Some(Outcome::Inconclusive),
        Some(Outcome::Error),
    ]
    .into_iter()
    .enumerate()
    {
        work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS;
        let id = work.open_with_timeout(
            &format!("c-expired-{n}"),
            receiver(),
            Some(DECISION_TIMEOUT_MS),
        );
        work.propose(&id, CANDIDATE, outcome, None);
        let before = read(work, &id)?;
        work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS;
        same(
            "a timeout leaves the record unchanged",
            read(work, &id)?,
            before.clone(),
        )?;
        let elsewhere = WorkScope {
            principal: "someone-else".to_owned(),
            ..scope()
        };
        same(
            "expiry does not reveal another scope's commission",
            work.record_disposition(&elsewhere, &id, accepted(CANDIDATE)),
            Err(WorkError::NotFound),
        )?;
        let impostor = principal(PrincipalKind::Person, "someone-else", "personal");
        same(
            "receiver check precedes expiry",
            record(work, &id, accepted_by(&impostor, CANDIDATE)),
            refused(DispositionRefusal::NotReceiver),
        )?;
        same(
            "candidate check precedes expiry",
            record(work, &id, accepted(OLDER)),
            refused(DispositionRefusal::CandidateMismatch),
        )?;
        for disposition in [
            accepted(CANDIDATE),
            rejected(CANDIDATE, RejectCategory::Incorrect),
        ] {
            same(
                "a new answer after expiry",
                record(work, &id, disposition),
                refused(DispositionRefusal::DecisionExpired),
            )?;
            same(
                "a late answer changes nothing",
                read(work, &id)?,
                before.clone(),
            )?;
        }
    }
    same("dispositions recorded after timeouts", work.recorded, 0)?;
    let empty = work.open_with_timeout("c-expired-empty", receiver(), Some(DECISION_TIMEOUT_MS));
    same(
        "no candidate precedes expiry",
        record(work, &empty, accepted(CANDIDATE)),
        refused(DispositionRefusal::CandidateMismatch),
    )?;
    work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS;
    let decided =
        work.open_with_timeout("c-expired-decided", receiver(), Some(DECISION_TIMEOUT_MS));
    work.propose(&decided, CANDIDATE, Some(Outcome::Pass), None);
    let decision = accepted(CANDIDATE);
    same(
        "an answer before expiry",
        record(work, &decided, decision.clone()),
        Ok(decision.clone()),
    )?;
    let before = read(work, &decided)?;
    work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS;
    same(
        "expiry precedes already_decided",
        record(
            work,
            &decided,
            rejected(CANDIDATE, RejectCategory::Incorrect),
        ),
        refused(DispositionRefusal::DecisionExpired),
    )?;
    same(
        "a repeat after expiry reads the committed answer",
        record(work, &decided, decision.clone()),
        Ok(decision),
    )?;
    same(
        "the committed record is unchanged",
        read(work, &decided)?,
        before,
    )?;
    same(
        "only the answer before expiry was recorded",
        work.recorded,
        1,
    )
}

/// Replay reads the committed answer and its first owner observation.
fn probe_deadline_replay(work: &mut Ledger) -> Result<(), String> {
    work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS;
    let id = work.open_with_timeout("c-deadline-replay", receiver(), Some(DECISION_TIMEOUT_MS));
    work.propose(&id, CANDIDATE, Some(Outcome::Pass), None);
    work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS - 1;
    let reads = work.clock.reads;
    let decision = accepted(CANDIDATE);
    same(
        "an on-time answer",
        record(work, &id, decision.clone()),
        Ok(decision.clone()),
    )?;
    same("one live clock read", work.clock.reads, reads + 1)?;
    same(
        "the original owner observation",
        work.disposition_operations[0].observed_at_unix_ms,
        PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS - 1,
    )?;
    work.clock.now_unix_ms = u64::MAX;
    same(
        "replay after expiry",
        record(work, &id, decision.clone()),
        Ok(decision),
    )?;
    same("no clock read on replay", work.clock.reads, reads + 1)?;
    same("one operation record", work.disposition_operations.len(), 1)?;
    same(
        "replay retains the original observation",
        work.disposition_operations[0].observed_at_unix_ms,
        PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS - 1,
    )
}

fn probe_no_decision_timeout(work: &mut Ledger) -> Result<(), String> {
    work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS;
    let id = work.open("c-no-timeout", receiver());
    work.propose(&id, CANDIDATE, Some(Outcome::Pass), None);
    same(
        "no sealed timeout",
        read(work, &id)?.decision_deadline_unix_ms,
        None,
    )?;
    work.clock.now_unix_ms = u64::MAX;
    let decision = accepted(CANDIDATE);
    same(
        "no expiry",
        record(work, &id, decision.clone()),
        Ok(decision),
    )
}

fn probe_decision_deadline(work: &mut Ledger) -> Result<(), String> {
    work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS;
    let id = work.open_with_timeout("c-deadline", receiver(), Some(DECISION_TIMEOUT_MS));
    work.propose(&id, OLDER, Some(Outcome::Pass), None);
    same(
        "the proposal time plus the sealed timeout",
        read(work, &id)?.decision_deadline_unix_ms,
        Some(PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS),
    )?;
    // A read uses the recorded proposal time.
    work.clock.now_unix_ms = PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS;
    let reads = work.clock.reads;
    same(
        "a later read keeps the deadline",
        read(work, &id)?.decision_deadline_unix_ms,
        Some(PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS),
    )?;
    same("verdict reads no clock", work.clock.reads, reads)?;
    work.propose(&id, CANDIDATE, None, None);
    same(
        "the latest candidate's proposal time",
        read(work, &id)?.decision_deadline_unix_ms,
        Some(PROPOSED_AT_UNIX_MS + DECISION_TIMEOUT_MS + DECISION_TIMEOUT_MS),
    )?;
    let saturated = work.open_with_timeout("c-saturated", receiver(), Some(u64::MAX));
    work.propose(&saturated, CANDIDATE, None, None);
    same(
        "overflow cannot remove expiry",
        read(work, &saturated)?.decision_deadline_unix_ms,
        Some(u64::MAX),
    )?;
    let immediate = work.open_with_timeout("c-immediate", receiver(), Some(0));
    work.propose(&immediate, CANDIDATE, Some(Outcome::Pass), None);
    same(
        "zero timeout expires at proposal",
        read(work, &immediate)?.decision_deadline_unix_ms,
        Some(work.clock.now_unix_ms),
    )?;
    same(
        "the deadline itself is expired",
        record(work, &immediate, accepted(CANDIDATE)),
        refused(DispositionRefusal::DecisionExpired),
    )
}

/// `already_decided`: once a disposition stands, a different one is
/// refused, a rejection with another reason included, and the standing
/// record is unchanged.
fn probe_already_decided(work: &mut Ledger) -> Result<(), String> {
    let id = work.open("c-decided", receiver());
    work.propose(&id, CANDIDATE, Some(Outcome::Pass), None);
    let standing = rejected(CANDIDATE, RejectCategory::Incorrect);
    same(
        "the first disposition",
        record(work, &id, standing.clone()),
        Ok(standing.clone()),
    )?;
    let mut with_text = standing.clone();
    if let Disposition::Rejected { reason, .. } = &mut with_text {
        reason.text = Some(ShortText::new("flaky on the second run").unwrap());
    }
    for other in [
        accepted(CANDIDATE),
        rejected(CANDIDATE, RejectCategory::NeedsRevision),
        with_text,
    ] {
        same(
            "a different disposition",
            record(work, &id, other),
            refused(DispositionRefusal::AlreadyDecided),
        )?;
    }
    same(
        "the standing record",
        read(work, &id)?.disposition,
        Some(standing),
    )?;
    same("dispositions recorded", work.recorded, 1)
}

/// The identical repeat: it answers the original record and records
/// nothing new, for an acceptance and for a rejection. Before any decision
/// (a timeout records nothing) the disposition reads awaiting acceptance.
fn probe_repeat(work: &mut Ledger) -> Result<(), String> {
    let id = work.open("c-repeat", receiver());
    work.propose(&id, CANDIDATE, Some(Outcome::Pass), None);
    let pending = read(work, &id)?.disposition;
    same("undecided", pending.clone(), None)?;
    same(
        "the undecided reading",
        Disposition::reading_of(pending.as_ref()),
        "awaiting acceptance",
    )?;
    let decision = accepted(CANDIDATE);
    for attempt in ["first", "repeat"] {
        same(
            attempt,
            record(work, &id, decision.clone()),
            Ok(decision.clone()),
        )?;
    }
    let other = work.open("c-repeat-reject", receiver());
    work.propose(&other, CANDIDATE, Some(Outcome::Fail), None);
    let rejection = rejected(CANDIDATE, RejectCategory::NeedsRevision);
    for attempt in ["first rejection", "repeated rejection"] {
        same(
            attempt,
            record(work, &other, rejection.clone()),
            Ok(rejection.clone()),
        )?;
    }
    same("dispositions recorded", work.recorded, 2)
}

/// The scope rule: another principal's or another session's scope, and an
/// unknown commission, are not found from both methods, and nothing is
/// recorded.
fn probe_scope(work: &mut Ledger) -> Result<(), String> {
    let id = work.open("c-scope", receiver());
    work.propose(&id, CANDIDATE, Some(Outcome::Pass), None);
    for other in [
        WorkScope {
            principal: "someone-else".to_owned(),
            ..scope()
        },
        WorkScope {
            session: session("rk_01ARZ3NDEKTSV4RRFFQ69G5FAW"),
            ..scope()
        },
    ] {
        same(
            "a verdict read from another scope",
            work.verdict(&other, &id),
            Err(WorkError::NotFound),
        )?;
        same(
            "a disposition from another scope",
            work.record_disposition(&other, &id, accepted(CANDIDATE)),
            Err(WorkError::NotFound),
        )?;
    }
    let unknown = commission("c-unknown");
    same(
        "an unknown commission's verdict",
        work.verdict(&scope(), &unknown),
        Err(WorkError::NotFound),
    )?;
    same(
        "an unknown commission's disposition",
        record(work, &unknown, accepted(CANDIDATE)),
        Err(WorkError::NotFound),
    )?;
    same("dispositions recorded", work.recorded, 0)
}

/// The probe holds on the reference ledger and goes red on the ledger that
/// drops `rule`.
fn proves(probe: fn(&mut Ledger) -> Result<(), String>, rule: Broken) {
    probe(&mut Ledger::default()).expect("the reference ledger keeps the rule");
    let sabotaged = probe(&mut Ledger::broken(rule));
    assert!(
        sabotaged.is_err(),
        "a ledger that drops {rule:?} must fail the probe"
    );
}

#[test]
fn a_disposition_by_anyone_but_the_named_receiver_is_not_receiver() {
    proves(
        probe_not_receiver,
        Broken::Refusal(DispositionRefusal::NotReceiver),
    );
}

#[test]
fn a_disposition_of_any_but_the_current_candidate_is_candidate_mismatch() {
    proves(
        probe_candidate_mismatch,
        Broken::Refusal(DispositionRefusal::CandidateMismatch),
    );
}

#[test]
fn an_acceptance_without_a_pass_is_not_passed_and_a_rejection_is_not() {
    proves(
        probe_not_passed,
        Broken::Refusal(DispositionRefusal::NotPassed),
    );
}

#[test]
fn a_late_disposition_is_decision_expired_and_changes_no_verdict() {
    proves(
        probe_decision_expired,
        Broken::Refusal(DispositionRefusal::DecisionExpired),
    );
}

#[test]
fn a_replay_after_the_deadline_uses_the_original_owner_observation() {
    for rule in [Broken::Repeat, Broken::ReplayClock, Broken::DecisionTime] {
        proves(probe_deadline_replay, rule);
    }
}

#[test]
fn no_sealed_timeout_never_expires() {
    proves(probe_no_decision_timeout, Broken::NoTimeout);
}

#[test]
fn verdict_returns_the_deadline_derived_from_the_latest_proposal_and_sealed_timeout() {
    proves(probe_decision_deadline, Broken::Deadline);
}

#[test]
fn a_different_disposition_after_one_stands_is_already_decided() {
    proves(
        probe_already_decided,
        Broken::Refusal(DispositionRefusal::AlreadyDecided),
    );
}

#[test]
fn an_identical_repeat_answers_the_original_record() {
    proves(probe_repeat, Broken::Repeat);
}

#[test]
fn another_scope_and_an_unknown_commission_are_not_found_from_both_methods() {
    proves(probe_scope, Broken::Scope);
}

#[test]
fn a_rework_is_a_new_commission_and_the_rejection_stands() {
    let mut work = Ledger::default();
    let first = work.open("c-1", receiver());
    work.propose(&first, OLDER, Some(Outcome::Fail), None);
    let rework = rejected(OLDER, RejectCategory::NeedsRevision);
    assert_eq!(
        record(&mut work, &first, rework.clone()),
        Ok(rework.clone())
    );
    let second = work.revise(&first, "c-2");
    assert_ne!(second, first, "a rework mints a new id");
    assert_eq!(work.verdict(&scope(), &second), Ok(None));
    work.propose(&second, CANDIDATE, Some(Outcome::Pass), None);
    let revised = read(&mut work, &second).unwrap();
    assert_eq!(revised.revision_of, Some(first.clone()));
    assert_eq!(revised.disposition, None);
    // The rejected candidate keeps its record under the old id.
    let old = read(&mut work, &first).unwrap();
    assert_eq!(old.candidate, oid(OLDER));
    assert_eq!(old.disposition, Some(rework));
    assert_eq!(old.revision_of, None);
    // The revision's candidate is decided under the new id only.
    assert_eq!(
        record(&mut work, &first, accepted(CANDIDATE)),
        refused(DispositionRefusal::CandidateMismatch)
    );
    assert_eq!(
        record(&mut work, &second, accepted(CANDIDATE)),
        Ok(accepted(CANDIDATE))
    );
}

#[test]
fn a_candidate_verdict_keeps_its_field_rules() {
    let good = CandidateVerdict {
        candidate: oid(CANDIDATE),
        verdict: Some(verdict_on(CANDIDATE, Outcome::Pass)),
        unverified_reason: None,
        disposition: Some(accepted(CANDIDATE)),
        decision_deadline_unix_ms: None,
        revision_of: None,
    };
    assert_eq!(good.check(), Ok(()));
    let reason = || Some(ShortText::new("the time budget ran out").unwrap());
    // Allowed beside the good record: a reason with no verdict or an
    // inconclusive one, and a rejection whatever the verdict.
    let allowed: Vec<Mutate<CandidateVerdict>> = vec![
        Box::new(move |v: &mut CandidateVerdict| {
            v.verdict = None;
            v.unverified_reason = reason();
            v.disposition = None;
        }),
        Box::new(move |v: &mut CandidateVerdict| {
            v.verdict = Some(verdict_on(CANDIDATE, Outcome::Inconclusive));
            v.unverified_reason = reason();
            v.disposition = Some(rejected(CANDIDATE, RejectCategory::Other));
        }),
        Box::new(|v: &mut CandidateVerdict| {
            v.verdict = Some(verdict_on(CANDIDATE, Outcome::Fail));
            v.disposition = Some(rejected(CANDIDATE, RejectCategory::Incorrect));
        }),
    ];
    for change in allowed {
        let mut record = good.clone();
        change(&mut record);
        assert_eq!(record.check(), Ok(()), "{record:?}");
    }
    let broken: Vec<(Mutate<CandidateVerdict>, CandidateVerdictFault)> = vec![
        (
            Box::new(|v: &mut CandidateVerdict| v.verdict = Some(verdict_on(OLDER, Outcome::Pass))),
            CandidateVerdictFault::VerdictForAnotherCandidate,
        ),
        (
            Box::new(move |v: &mut CandidateVerdict| v.unverified_reason = reason()),
            CandidateVerdictFault::UnverifiedReasonWithAResult,
        ),
        (
            Box::new(move |v: &mut CandidateVerdict| {
                v.verdict = Some(verdict_on(CANDIDATE, Outcome::Fail));
                v.unverified_reason = reason();
                v.disposition = None;
            }),
            CandidateVerdictFault::UnverifiedReasonWithAResult,
        ),
        (
            Box::new(|v: &mut CandidateVerdict| v.disposition = Some(accepted(OLDER))),
            CandidateVerdictFault::DispositionForAnotherCandidate,
        ),
        (
            Box::new(|v: &mut CandidateVerdict| {
                v.verdict = Some(verdict_on(CANDIDATE, Outcome::Fail))
            }),
            CandidateVerdictFault::AcceptedWithoutAPass,
        ),
        (
            Box::new(|v: &mut CandidateVerdict| v.verdict = None),
            CandidateVerdictFault::AcceptedWithoutAPass,
        ),
    ];
    for (change, fault) in broken {
        let mut record = good.clone();
        change(&mut record);
        assert_eq!(record.check(), Err(fault), "{record:?}");
    }
    // A pass bound to an older candidate, beside a newer current one,
    // admits no acceptance: `admit_disposition` refuses one as
    // `not_passed` on such a record, so a Work owner whose record drifted
    // from the field rules still cannot accept without a pass on that
    // candidate. A rejection stays open on it. Beside it, the same record
    // with the pass bound to the current candidate admits the acceptance.
    let principal = scope().principal;
    let undecided = CandidateVerdict {
        disposition: None,
        ..good.clone()
    };
    assert!(undecided.admits_acceptance());
    assert_eq!(
        admit_disposition(
            Some(&undecided),
            &receiver(),
            &principal,
            &accepted(CANDIDATE),
            false,
        ),
        Ok(DispositionAdmission::Record)
    );
    let drifted = CandidateVerdict {
        verdict: Some(verdict_on(OLDER, Outcome::Pass)),
        ..undecided
    };
    assert_eq!(
        drifted.check(),
        Err(CandidateVerdictFault::VerdictForAnotherCandidate)
    );
    assert!(!drifted.admits_acceptance(), "{drifted:?}");
    assert_eq!(
        admit_disposition(
            Some(&drifted),
            &receiver(),
            &principal,
            &accepted(CANDIDATE),
            false,
        ),
        Err(DispositionRefusal::NotPassed)
    );
    let rejection = rejected(CANDIDATE, RejectCategory::Incorrect);
    assert_eq!(
        admit_disposition(Some(&drifted), &receiver(), &principal, &rejection, false),
        Ok(DispositionAdmission::Record)
    );
}

#[test]
fn the_commission_wire_and_the_refusal_words() {
    // A commission id is a bounded token, checked built and decoded.
    assert_eq!(
        serde_json::to_value(commission("c-1")).unwrap(),
        json!("c-1")
    );
    assert_eq!(
        serde_json::from_value::<CommissionId>(json!("c-1")).unwrap(),
        commission("c-1")
    );
    let long = "c".repeat(129);
    for bad in ["", "two words", "quote\"d", long.as_str()] {
        assert!(CommissionId::new(bad).is_err(), "{bad:?}");
        assert!(
            serde_json::from_value::<CommissionId>(json!(bad)).is_err(),
            "{bad:?}"
        );
    }
    // The five refusal words, frozen, and their place in WorkError.
    let words: Vec<&str> = DispositionRefusal::ALL
        .iter()
        .map(|refusal| refusal.wire())
        .collect();
    assert_eq!(
        words,
        [
            "candidate_mismatch",
            "not_receiver",
            "not_passed",
            "decision_expired",
            "already_decided"
        ]
    );
    for refusal in DispositionRefusal::ALL {
        let error = WorkError::Disposition(*refusal);
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(value, json!({ "disposition": refusal.wire() }));
        assert_eq!(serde_json::from_value::<WorkError>(value).unwrap(), error);
        assert_eq!(
            error.to_string(),
            format!("disposition refused: {}", refusal.wire())
        );
    }
    assert!(serde_json::from_value::<WorkError>(json!({ "disposition": "rework" })).is_err());
    assert!(serde_json::from_value::<DispositionRefusal>(json!("not_verified")).is_err());
    // The record: every member present, "not run" spelled by absence and
    // never by a word, and unknown members refused.
    let unrun = CandidateVerdict {
        candidate: oid(CANDIDATE),
        verdict: None,
        unverified_reason: Some(ShortText::new("the check has not run").unwrap()),
        disposition: None,
        decision_deadline_unix_ms: None,
        revision_of: Some(commission("c-0")),
    };
    let value = serde_json::to_value(&unrun).unwrap();
    assert_eq!(
        value,
        json!({
            "candidate": CANDIDATE,
            "verdict": null,
            "unverified_reason": "the check has not run",
            "disposition": null,
            "decision_deadline_unix_ms": null,
            "revision_of": "c-0",
        })
    );
    assert_eq!(
        serde_json::from_value::<CandidateVerdict>(value.clone()).unwrap(),
        unrun
    );
    let mut legacy = value.clone();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("decision_deadline_unix_ms");
    assert_eq!(
        serde_json::from_value::<CandidateVerdict>(legacy).unwrap(),
        unrun
    );
    let mut worded = value.clone();
    worded["verdict"] = json!("not_checked");
    assert!(serde_json::from_value::<CandidateVerdict>(worded).is_err());
    let mut extra = value;
    extra["outcome"] = json!("pass");
    assert!(serde_json::from_value::<CandidateVerdict>(extra).is_err());
    let decided = CandidateVerdict {
        verdict: Some(verdict_on(CANDIDATE, Outcome::Pass)),
        unverified_reason: None,
        disposition: Some(accepted(CANDIDATE)),
        decision_deadline_unix_ms: Some(u64::MAX),
        revision_of: None,
        ..unrun
    };
    let text = serde_json::to_string(&decided).unwrap();
    assert_eq!(
        serde_json::from_str::<CandidateVerdict>(&text).unwrap(),
        decided
    );
}
