//! Secret references (the operator's secrets ruling, 8 November; recorded
//! as an A33 amendment). A call, an effect, an attempt and a receipt name a
//! secret only by a typed reference to a record under Throttle's custody,
//! never by its value; a receipt keeps an optional place for the id of the
//! lease Throttle granted at dispatch.
//!
//! The reference has no member for a value, a workspace record's reference
//! names its workspace and no other does, its name grammar refuses the
//! shapes of real values, a refusal never repeats the refused text (a
//! number or a boolean where a name belongs included), and its `Debug`
//! shows the reference only.

use hv_contracts::ident::{ID_MAX_BYTES, Token};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::capability::DescriptorRef;
use hv_contracts::ports::work::{AttemptReceipt, AttemptSpec};
use hv_contracts::tools::effect::IsolationMechanism;
use hv_contracts::tools::native::text_digest;
use hv_contracts::tools::secret::{
    LeaseId, SECRET_NAME_MAX_BYTES, SECRET_WORD_MAX_BYTES, SecretName, SecretNameError, SecretRef,
    SecretRefError, SecretScope,
};
use serde::Serialize;
use serde_json::json;

/// The fixture workspace (the service's workspace id).
const WORKSPACE: &str = "ws-1";

/// The reference to `name` in `scope`: of the fixture workspace for a
/// workspace record.
fn reference(scope: SecretScope, name: &str) -> SecretRef {
    let workspace = (scope == SecretScope::Workspace).then_some(WORKSPACE);
    SecretRef::new(scope, workspace, name).expect("a fixture name")
}

/// An attempt as the members before payloads wrote it, with its scope.
fn attempt(env_refs: serde_json::Value) -> serde_json::Value {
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
        "env_refs": env_refs,
    })
}

#[test]
fn every_record_has_one_of_the_rulings_three_scopes() {
    let words: Vec<&str> = SecretScope::ALL.iter().map(|scope| scope.wire()).collect();
    assert_eq!(words, ["workspace", "coordinator", "fleet"]);
}

#[test]
fn a_reference_is_a_scope_a_workspace_and_a_name_on_the_wire() {
    let github = reference(SecretScope::Workspace, "github.deploy-key");
    let text = serde_json::to_string(&github).unwrap();
    assert_eq!(
        text,
        r#"{"scope":"workspace","workspace":"ws-1","name":"github.deploy-key"}"#
    );
    assert_eq!(serde_json::from_str::<SecretRef>(&text).unwrap(), github);
    assert_eq!(github.scope(), SecretScope::Workspace);
    assert_eq!(github.workspace().map(|id| id.as_str()), Some(WORKSPACE));
    assert_eq!(github.name().as_str(), "github.deploy-key");
    // A coordinator or Fleet record's reference names no workspace, and its
    // wire form has no such member.
    let resend = reference(SecretScope::Fleet, "resend.api");
    let text = serde_json::to_string(&resend).unwrap();
    assert_eq!(text, r#"{"scope":"fleet","name":"resend.api"}"#);
    assert_eq!(serde_json::from_str::<SecretRef>(&text).unwrap(), resend);
    assert_eq!(resend.workspace(), None);
    // No member carries a value: a planted one is refused.
    for planted in [
        r#"{"scope":"workspace","workspace":"ws-1","name":"github.deploy-key","value":"x"}"#,
        r#"{"scope":"workspace","workspace":"ws-1","name":"github.deploy-key","token":"x"}"#,
    ] {
        assert!(
            serde_json::from_str::<SecretRef>(planted).is_err(),
            "{planted}"
        );
    }
    // The old untyped form, a bare string, is refused, and so is a scope
    // the ruling does not name.
    assert!(serde_json::from_str::<SecretRef>(r#""vault.deploy""#).is_err());
    assert!(serde_json::from_str::<SecretRef>(r#"{"scope":"global","name":"a"}"#).is_err());
}

#[test]
fn a_workspace_records_reference_names_its_workspace_and_no_other_does() {
    // A workspace reference without its workspace (the form before it was
    // named) would be ambiguous across workspaces: refused.
    let ambiguous = r#"{"scope":"workspace","name":"cargo.registry"}"#;
    let error = serde_json::from_str::<SecretRef>(ambiguous).unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&SecretRefError::WorkspaceMissing.to_string()),
        "{error}"
    );
    assert_eq!(
        SecretRef::new(SecretScope::Workspace, None, "cargo.registry"),
        Err(SecretRefError::WorkspaceMissing)
    );
    // A coordinator or Fleet reference that names a workspace: refused.
    for scope in [SecretScope::Coordinator, SecretScope::Fleet] {
        let wire = json!({"scope": scope.wire(), "workspace": "ws-1", "name": "deploy"});
        assert!(
            serde_json::from_value::<SecretRef>(wire).is_err(),
            "{scope}"
        );
        assert_eq!(
            SecretRef::new(scope, Some("ws-1"), "deploy"),
            Err(SecretRefError::WorkspaceNotAllowed),
            "{scope}"
        );
    }
    // The workspace is a bounded id.
    let long = "w".repeat(ID_MAX_BYTES + 1);
    assert_eq!(
        SecretRef::new(SecretScope::Workspace, Some(long.as_str()), "deploy"),
        Err(SecretRefError::WorkspaceNotAnId)
    );
    let wire = json!({"scope": "workspace", "workspace": long, "name": "deploy"});
    assert!(serde_json::from_value::<SecretRef>(wire).is_err());
    // A refused name is still the name's refusal.
    assert_eq!(
        SecretRef::new(SecretScope::Fleet, None, "PATH"),
        Err(SecretRefError::Name(SecretNameError::NotAName))
    );
}

#[test]
fn names_of_records_fit() {
    let word = "a".repeat(SECRET_WORD_MAX_BYTES);
    let longest = ["abcdefg"; 8].join(".");
    assert_eq!(longest.len(), SECRET_NAME_MAX_BYTES - 1);
    for name in [
        "a",
        "github.deploy-key",
        "resend_api",
        "google.workspace-oauth",
        "beyond-work.tenant7",
        word.as_str(),
        longest.as_str(),
    ] {
        assert_eq!(
            SecretName::new(name).map(|n| n.as_str().to_owned()),
            Ok(name.to_owned())
        );
    }
}

#[test]
fn a_value_does_not_fit_in_a_name_and_a_refusal_never_repeats_it() {
    // The shapes of real secret values. These are fixture strings, not
    // secrets.
    let values = [
        // A provider key: a prefix and mixed case.
        "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
        // A personal access token.
        "ghp_0123456789abcdefABCDEF0123456789abcd",
        // A lowercase hex secret: one long word.
        "f3c19a7e5b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a",
        // A JSON web token.
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
        // An environment assignment.
        "token=abc",
        // Base64 with a slash and padding.
        "c2VjcmV0/dmFsdWU+==",
        // A URL with credentials.
        "https://user:pass@example.com",
        // A variable name, which names no record.
        "PATH",
    ];
    for value in values {
        let refused = SecretName::new(value).expect_err(value);
        assert!(!refused.to_string().contains(value), "{value}");
        let wire = json!({"scope": "fleet", "name": value}).to_string();
        let error = serde_json::from_str::<SecretRef>(&wire)
            .expect_err(value)
            .to_string();
        assert!(!error.contains(value), "{value}: {error}");
    }
    // A number or a boolean pasted where a name belongs (a numeric token,
    // a PIN) is refused as not a name, through the text decoder and the
    // value decoder alike, and its error never quotes it: serde's own
    // invalid-type error would.
    for (value, quoted) in [
        (json!(73_591_046_u64), "73591046"),
        (json!(-73_591_046_i64), "73591046"),
        (json!(7359.25), "7359"),
        (json!(true), "true"),
    ] {
        let wire = json!({"scope": "fleet", "name": value});
        let from_text = serde_json::from_str::<SecretRef>(&wire.to_string())
            .expect_err(quoted)
            .to_string();
        let from_value = serde_json::from_value::<SecretRef>(wire)
            .expect_err(quoted)
            .to_string();
        for error in [from_text, from_value] {
            assert!(!error.contains(quoted), "{quoted}: {error}");
            assert!(
                error.contains(&SecretNameError::NotAName.to_string()),
                "{quoted}: {error}"
            );
        }
    }
    assert_eq!(
        SecretName::new("f3c19a7e5b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a"),
        Err(SecretNameError::WordTooLong {
            max_bytes: SECRET_WORD_MAX_BYTES
        })
    );
    assert_eq!(SecretName::new(""), Err(SecretNameError::Empty));
    assert_eq!(
        SecretName::new(&"a.".repeat(SECRET_NAME_MAX_BYTES)),
        Err(SecretNameError::TooLong {
            max_bytes: SECRET_NAME_MAX_BYTES
        })
    );
    assert_eq!(SecretName::new("9lives"), Err(SecretNameError::NotAName));
    // Words are never empty.
    for name in ["a..b", "a.", "deploy-_key"] {
        assert_eq!(
            SecretName::new(name),
            Err(SecretNameError::NotAName),
            "{name}"
        );
    }
    assert_eq!(SecretName::new("PATH"), Err(SecretNameError::NotAName));
}

#[test]
fn the_debug_form_shows_the_reference_only() {
    let resend = reference(SecretScope::Fleet, "resend.api");
    assert_eq!(format!("{resend:?}"), "SecretRef(fleet/resend.api)");
    assert_eq!(
        format!(
            "{:?}",
            vec![resend, reference(SecretScope::Coordinator, "deploy")]
        ),
        "[SecretRef(fleet/resend.api), SecretRef(coordinator/deploy)]"
    );
    let cargo = reference(SecretScope::Workspace, "cargo.registry");
    assert_eq!(
        format!("{cargo:?}"),
        "SecretRef(workspace:ws-1/cargo.registry)"
    );
}

#[test]
fn an_attempt_names_its_secrets_by_typed_reference_only() {
    let typed = attempt(json!([
        {"scope": "workspace", "workspace": "ws-1", "name": "cargo.registry"}
    ]));
    let spec: AttemptSpec = serde_json::from_value(typed).unwrap();
    assert_eq!(
        spec.env_refs,
        [reference(SecretScope::Workspace, "cargo.registry")]
    );
    // A variable name or a value in the old untyped form does not decode.
    for untyped in [json!(["PATH"]), json!(["sk-ant-api03-AbCd"])] {
        assert!(
            serde_json::from_value::<AttemptSpec>(attempt(untyped.clone())).is_err(),
            "{untyped}"
        );
    }
}

#[test]
fn the_receipt_records_the_references_and_the_lease_id_only() {
    let receipt = AttemptReceipt {
        arguments_digest: Some(text_digest("{}")),
        effect_digest: None,
        descriptor: None,
        isolation: IsolationMechanism::None,
        env_refs: vec![reference(SecretScope::Workspace, "cargo.registry")],
        credential_refs: Vec::new(),
        lease_id: Some(LeaseId(Token::new("lease-01").unwrap())),
    };
    let value = serde_json::to_value(&receipt).unwrap();
    assert_eq!(value["lease_id"], "lease-01");
    assert_eq!(
        value["env_refs"],
        json!([{"scope": "workspace", "workspace": "ws-1", "name": "cargo.registry"}])
    );
    assert_eq!(
        serde_json::from_value::<AttemptReceipt>(value.clone()).unwrap(),
        receipt
    );
    // A receipt written before references and leases decodes with none.
    let old: AttemptReceipt = serde_json::from_value(json!({
        "arguments_digest": null,
        "effect_digest": null,
        "isolation": "none",
    }))
    .unwrap();
    assert!(old.env_refs.is_empty() && old.credential_refs.is_empty());
    assert_eq!(old.lease_id, None);
    // There is no member for a delivered value.
    let mut planted = value;
    planted["lease_value"] = json!("x");
    assert!(serde_json::from_value::<AttemptReceipt>(planted).is_err());
    // A lease id is bounded.
    let long = "a".repeat(ID_MAX_BYTES + 1);
    assert!(serde_json::from_value::<LeaseId>(json!(long)).is_err());
}

#[test]
fn attempt_receipt_without_the_descriptor_member_decodes() {
    let receipt: AttemptReceipt = serde_json::from_value(json!({
        "arguments_digest": null,
        "effect_digest": null,
        "isolation": "none",
    }))
    .expect("a receipt written before descriptors decodes");
    assert_eq!(receipt.descriptor, None);
}

#[test]
fn attempt_receipt_wire_round_trip_is_exact() {
    #[derive(Serialize)]
    struct PriorReceipt {
        arguments_digest: Option<String>,
        effect_digest: Option<String>,
        isolation: IsolationMechanism,
        env_refs: Vec<SecretRef>,
        credential_refs: Vec<SecretRef>,
        lease_id: Option<LeaseId>,
    }

    let receipt = AttemptReceipt {
        arguments_digest: Some(text_digest("{}")),
        effect_digest: None,
        descriptor: Some(DescriptorRef {
            name: "deploy".to_owned(),
            version: 7,
        }),
        isolation: IsolationMechanism::None,
        env_refs: Vec::new(),
        credential_refs: Vec::new(),
        lease_id: None,
    };
    let bytes = serde_json::to_vec(&receipt).expect("receipt encodes");
    let decoded: AttemptReceipt = serde_json::from_slice(&bytes).expect("receipt decodes");
    assert_eq!(decoded, receipt);
    assert_eq!(
        serde_json::to_vec(&decoded).expect("receipt re-encodes"),
        bytes
    );
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("receipt is JSON");
    assert_eq!(value["descriptor"]["version"], 7);

    let prior = PriorReceipt {
        arguments_digest: receipt.arguments_digest.clone(),
        effect_digest: receipt.effect_digest.clone(),
        isolation: receipt.isolation,
        env_refs: receipt.env_refs.clone(),
        credential_refs: receipt.credential_refs.clone(),
        lease_id: receipt.lease_id.clone(),
    };
    let without_descriptor = serde_json::to_vec(&prior).expect("the prior receipt encodes");
    assert_ne!(without_descriptor, bytes);
}
