//! The resolved effect and its digest (`docs/architecture/verified-workspace-changes.md`,
//! "Exact review and execution binding"; hypervibe #135).
//!
//! The effect digest is the second canonical digest: it changes when the
//! working directory, the declared context, the payload, a reference (its
//! workspace included) or the footprint changes, it does not depend on the
//! member order or spacing of the text an effect was decoded from, and its
//! encoding is pinned by a golden so every implementation computes it one
//! way. The isolation is a typed word that the context and the receipt
//! share, and a word outside the vocabulary does not decode.

use hv_contracts::model::WireEnum;
use hv_contracts::ports::work::{AttemptPayload, AttemptReceipt};
use hv_contracts::tools::effect::{
    ExecutionContext, ISOLATION_MECHANISMS, IsolationMechanism, ResolvedEffect,
};
use hv_contracts::tools::footprint::RequestFootprint;
use hv_contracts::tools::native::{ToolArguments, WriteArgs, text_digest};
use hv_contracts::tools::secret::{SecretRef, SecretScope};

/// The write fixture's effect (`conformance/tools/write.json`).
fn write_effect() -> ResolvedEffect {
    let arguments = ToolArguments::Write(WriteArgs {
        path: "notes.txt".to_owned(),
        content: "hello\n".to_owned(),
    });
    ResolvedEffect {
        tool: "write".to_owned(),
        payload: AttemptPayload::from_arguments(&arguments).unwrap(),
        cwd: None,
        context: ExecutionContext {
            workspace_root: "/work/repo".to_owned(),
            isolation: IsolationMechanism::None,
        },
        env_refs: Vec::new(),
        credential_refs: Vec::new(),
        footprint: RequestFootprint::of(&arguments),
    }
}

#[test]
fn the_effect_digest_is_pinned_and_covers_the_canonical_form() {
    let effect = write_effect();
    assert_eq!(
        effect.canonical_json(),
        concat!(
            r#"{"tool":"write","payload":{"kind":"write","body":{"path":"notes.txt","content":"hello\n"}},"#,
            r#""cwd":null,"context":{"workspace_root":"/work/repo","isolation":"none"},"#,
            r#""env_refs":[],"credential_refs":[],"#,
            r#""footprint":{"reads":[],"writes":["notes.txt"],"network":[],"programs":[],"#,
            r#""sudo":false,"pipe_download_to_shell":false,"stream":false,"opaque":false}}"#,
        )
    );
    assert_eq!(
        effect.effect_digest(),
        text_digest(&effect.canonical_json())
    );
    // The golden the write fixture carries: an executor in any crate
    // recomputes exactly this.
    assert_eq!(
        effect.effect_digest(),
        "sha256:2ac3dd3850fe710fa6e7465c48249acb2db6fb365dc63cee9ee7c209a4a76a07"
    );
}

#[test]
fn the_effect_digest_changes_with_every_part_of_the_effect() {
    let base = write_effect();
    let digest = base.effect_digest();
    let with = |change: &dyn Fn(&mut ResolvedEffect)| {
        let mut effect = base.clone();
        change(&mut effect);
        effect
    };
    let changed = [
        ("cwd", with(&|e| e.cwd = Some("docs".to_owned()))),
        (
            "workspace root",
            with(&|e| e.context.workspace_root = "/".to_owned()),
        ),
        // The isolation has one word today (`none`), so it has no leg
        // here; the next mechanism adds one.
        (
            "payload",
            with(&|e| {
                e.payload = AttemptPayload::Write(WriteArgs {
                    path: "notes.txt".to_owned(),
                    content: "hello\r\n".to_owned(),
                })
            }),
        ),
        (
            "target",
            with(&|e| {
                e.payload = AttemptPayload::Write(WriteArgs {
                    path: ".git/config".to_owned(),
                    content: "hello\n".to_owned(),
                })
            }),
        ),
        (
            "environment reference",
            with(&|e| e.env_refs = vec![cargo_registry("ws-1")]),
        ),
        (
            "credential reference",
            with(&|e| {
                e.credential_refs =
                    vec![SecretRef::new(SecretScope::Fleet, None, "vault.deploy").unwrap()]
            }),
        ),
        (
            "footprint",
            with(&|e| e.footprint.network = vec!["example.com".to_owned()]),
        ),
        ("tool", with(&|e| e.tool = "plugin.write".to_owned())),
    ];

    for (part, effect) in changed {
        assert_ne!(effect.effect_digest(), digest, "{part}");
    }
    assert_eq!(base.effect_digest(), digest, "deterministic");
    // The same record name in another workspace is another record.
    assert_ne!(
        with(&|e| e.env_refs = vec![cargo_registry("ws-1")]).effect_digest(),
        with(&|e| e.env_refs = vec![cargo_registry("ws-2")]).effect_digest(),
        "the reference's workspace"
    );
}

/// The workspace record `cargo.registry` of `workspace`.
fn cargo_registry(workspace: &str) -> SecretRef {
    SecretRef::new(SecretScope::Workspace, Some(workspace), "cargo.registry").unwrap()
}

#[test]
fn the_isolation_is_one_typed_word_for_the_context_and_the_receipt() {
    let words: Vec<&str> = IsolationMechanism::ALL
        .iter()
        .map(|mechanism| mechanism.wire())
        .collect();
    assert_eq!(words, ISOLATION_MECHANISMS);
    assert_eq!(ISOLATION_MECHANISMS, ["none"]);
    let context = write_effect().context;
    assert_eq!(serde_json::to_value(&context).unwrap()["isolation"], "none");
    // The receipt takes the same type, so the engine's resolver and the
    // executor's receipt cannot spell the word two ways.
    let receipt: AttemptReceipt = serde_json::from_value(serde_json::json!({
        "arguments_digest": null,
        "effect_digest": null,
        "isolation": "none",
    }))
    .unwrap();
    assert_eq!(receipt.isolation, context.isolation);
    // A spelling outside the vocabulary decodes in neither place.
    let ordered = serde_json::to_value(write_effect()).unwrap();
    for spelling in ["None", "no_sandbox", "container", ""] {
        let mut effect = ordered.clone();
        effect["context"]["isolation"] = serde_json::json!(spelling);
        assert!(
            serde_json::from_value::<ResolvedEffect>(effect).is_err(),
            "{spelling}"
        );
        let receipt = serde_json::json!({
            "arguments_digest": null,
            "effect_digest": null,
            "isolation": spelling,
        });
        assert!(
            serde_json::from_value::<AttemptReceipt>(receipt).is_err(),
            "{spelling}"
        );
    }
}

#[test]
fn the_effect_digest_does_not_depend_on_member_order_or_spacing() {
    let ordered = r#"{"tool":"write","payload":{"kind":"write","body":{"path":"notes.txt","content":"hello\n"}},"cwd":null,"context":{"workspace_root":"/work/repo","isolation":"none"},"env_refs":[],"credential_refs":[],"footprint":{"reads":[],"writes":["notes.txt"],"network":[],"programs":[],"sudo":false,"pipe_download_to_shell":false,"stream":false,"opaque":false}}"#;
    let shuffled = r#"{
        "footprint": {"opaque": false, "stream": false, "pipe_download_to_shell": false,
            "sudo": false, "programs": [], "network": [], "writes": ["notes.txt"], "reads": []},
        "credential_refs": [], "env_refs": [],
        "context": {"isolation": "none", "workspace_root": "/work/repo"},
        "cwd": null,
        "payload": {"body": {"content": "hello\n", "path": "notes.txt"}, "kind": "write"},
        "tool": "write"
    }"#;
    let a: ResolvedEffect = serde_json::from_str(ordered).unwrap();
    let b: ResolvedEffect = serde_json::from_str(shuffled).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.effect_digest(), b.effect_digest());
    assert_eq!(a.effect_digest(), write_effect().effect_digest());
    // The text's own digest differs: only the canonical form is stable.
    assert_ne!(text_digest(shuffled), a.effect_digest());
}

#[test]
fn an_effect_refuses_unknown_members() {
    // A secret value has no member to travel in.
    let planted = r#"{"tool":"write","payload":{"kind":"write","body":{"path":"notes.txt","content":"x"}},"cwd":null,"context":{"workspace_root":"/work/repo","isolation":"none","api_key":"planted"},"env_refs":[],"credential_refs":[],"footprint":{"reads":[],"writes":[],"network":[],"programs":[],"sudo":false,"pipe_download_to_shell":false,"stream":false,"opaque":false}}"#;
    assert!(serde_json::from_str::<ResolvedEffect>(planted).is_err());
    let unplanted = planted.replace(r#","api_key":"planted""#, "");
    assert!(serde_json::from_str::<ResolvedEffect>(&unplanted).is_ok());
}
