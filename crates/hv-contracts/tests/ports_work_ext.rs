//! SPEC-TOOLS section 10.2, `ports_work_ext.rs`: the Work port's extensions
//! and the executor's conformance fixtures (sections 4.3 and 4.4; decision
//! D-T5; PRD RKT-SF-2).
//!
//! An attempt written before payloads still decodes and is refused by the
//! executor check; every payload and status round-trips; the fixtures under
//! `conformance/tools/` decode typed, re-encode byte for byte, carry the
//! digest of their payload and the footprint of their arguments, and use
//! only the listed failure codes; no attempt carries a credential-shaped
//! member.

mod contract_values;

use std::fs;
use std::path::Path;

use contract_values::all_keys;
use hv_contracts::ident::{Generation, OperationId};
use hv_contracts::ports::work::{
    ApprovalDecisionWord, ApprovalRef, AttemptControl, AttemptPayload, AttemptSpec, AttemptStatus,
    FAILURE_CODES, PayloadRefusal,
};
use hv_contracts::tools::footprint::RequestFootprint;
use hv_contracts::tools::native::{NativeBounds, NativeTool, ToolArguments, WriteArgs};
use hv_contracts::tools::result::{ElicitationAnswer, ElicitationValue, McpElicitationRequest};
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
    hv_contracts::model::WireEnum::wire(tool)
}

fn old_spec() -> serde_json::Value {
    json!({
        "operation_id": "018f6b1e-7c3a-7d4e-9f00-0000000000aa",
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
            "mcp",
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
                // The shell's footprint is the command parser's (hv-policy);
                // every other native footprint is derived here.
                if tool != NativeTool::Shell {
                    assert_eq!(
                        spec.footprint,
                        Some(RequestFootprint::of(&arguments)),
                        "{name}"
                    );
                }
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
    assert_eq!(FAILURE_CODES.len(), 17);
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
    assert_eq!(spec.approval, None);
    assert_eq!(spec.verified_payload(), Err(PayloadRefusal::Missing));
    assert_eq!(PayloadRefusal::Missing.reason(), "payload_missing");
    assert_eq!(
        PayloadRefusal::DigestMismatch.to_string(),
        "arguments_digest_mismatch"
    );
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
        arguments_digest: Some(admitted.clone()),
        approval: Some(ApprovalRef {
            request: "req-1".to_owned(),
            revision: 2,
            decision: ApprovalDecisionWord::AllowAlways,
            answered_via: None,
            principal: Some("christian".to_owned()),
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
    assert_eq!(serde_json::to_value(&payload).unwrap()["kind"], "opaque");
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
