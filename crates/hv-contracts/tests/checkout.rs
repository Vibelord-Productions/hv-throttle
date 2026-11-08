//! `hv-contracts::ports::checkout`: the document path and the receipt wire
//! forms the checkout owner and the document writer share.

use hv_contracts::ports::checkout::{ApplyPolicy, ChangeReceipt, DocumentPath, PathError};
use serde_json::json;

#[test]
fn a_document_path_decodes_only_when_it_parses() {
    let path: DocumentPath = serde_json::from_value(json!("docs/AGENTS.md")).expect("decode");
    assert_eq!(path.as_str(), "docs/AGENTS.md");
    assert_eq!(path.file_name(), "AGENTS.md");
    assert_eq!(
        serde_json::to_value(&path).expect("encode"),
        json!("docs/AGENTS.md")
    );
    for bad in [
        "",
        "/etc/passwd",
        "../x",
        ".git/config",
        "app/.env",
        ".cursor/mcp.json",
    ] {
        assert!(
            serde_json::from_value::<DocumentPath>(json!(bad)).is_err(),
            "{bad:?} decoded"
        );
    }
    assert_eq!(DocumentPath::parse("a//b"), Err(PathError::EmptySegment));
}

#[test]
fn a_change_receipt_has_exactly_its_members() {
    let receipt = ChangeReceipt {
        head_before: "a1".into(),
        head_after: "b2".into(),
        blob_before: None,
        blob_after: "c3".into(),
        commit: "b2".into(),
        branch: "main".into(),
        proposed: false,
    };
    let mut encoded = serde_json::to_value(&receipt).expect("encode");
    let back: ChangeReceipt = serde_json::from_value(encoded.clone()).expect("decode");
    assert_eq!(back, receipt);
    encoded["pr_url"] = json!("https://example.invalid/pr/1");
    assert!(
        serde_json::from_value::<ChangeReceipt>(encoded).is_err(),
        "the checkout owner never reports a forge object"
    );
}

#[test]
fn the_apply_policy_defaults_to_auto_and_spells_snake_case() {
    assert_eq!(ApplyPolicy::default(), ApplyPolicy::Auto);
    assert_eq!(
        serde_json::to_value(ApplyPolicy::Propose).expect("encode"),
        json!("propose")
    );
}
