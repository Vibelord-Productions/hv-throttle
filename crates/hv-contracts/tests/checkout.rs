//! `hv-contracts::ports::checkout`: the document path, the git object id and
//! the receipt wire forms the checkout owner and the document writer share.

use hv_contracts::ident::OperationId;
use hv_contracts::ports::checkout::{
    ApplyPolicy, ChangeReceipt, DocumentPath, GitObjectId, Head, ObjectIdError, PathError,
};
use serde_json::json;

const SHA1: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn id(text: &str) -> GitObjectId {
    GitObjectId::parse(text).expect("an object id")
}

#[test]
fn a_document_path_is_structural_and_decodes_only_when_it_parses() {
    let path: DocumentPath = serde_json::from_value(json!("docs/AGENTS.md")).expect("decode");
    assert_eq!(path.as_str(), "docs/AGENTS.md");
    assert_eq!(path.file_name(), "AGENTS.md");
    assert_eq!(
        serde_json::to_value(&path).expect("encode"),
        json!("docs/AGENTS.md")
    );
    for bad in ["", "/etc/passwd", "../x", ".git/config", "a//b", "a\\b"] {
        assert!(
            serde_json::from_value::<DocumentPath>(json!(bad)).is_err(),
            "{bad:?} decoded"
        );
    }
    // The protected floor belongs to `policy.protected_paths`, enforced by
    // the checkout owner's guard, never to this structural check.
    for floor in [".env", ".npmrc", ".cursor/mcp.json", ".hyper/binding"] {
        assert!(DocumentPath::parse(floor).is_ok(), "{floor:?}");
    }
    assert_eq!(DocumentPath::parse("a//b"), Err(PathError::EmptySegment));
}

#[test]
fn a_git_object_id_is_sha1_or_sha256_lowercase_hex() {
    assert_eq!(id(SHA1).as_str(), SHA1);
    assert_eq!(id(SHA256).as_str(), SHA256);
    assert_eq!(GitObjectId::parse("abc"), Err(ObjectIdError::Length));
    assert_eq!(
        GitObjectId::parse(&SHA1.to_uppercase()),
        Err(ObjectIdError::NotHex)
    );
    assert_eq!(
        GitObjectId::parse(&"g".repeat(40)),
        Err(ObjectIdError::NotHex)
    );
    assert!(serde_json::from_value::<GitObjectId>(json!("HEAD")).is_err());
}

#[test]
fn a_head_and_a_change_receipt_have_exactly_their_members() {
    let head = Head {
        branch: "main".into(),
        commit: id(SHA1),
    };
    let encoded = serde_json::to_value(&head).expect("encode");
    assert_eq!(encoded, json!({"branch": "main", "commit": SHA1}));
    let receipt = ChangeReceipt {
        operation_id: OperationId::new("0193f1c2-7a4e-7d10-9b2c-3f5e6a7b8c9d").expect("id"),
        head_before: id(SHA1),
        head_after: id(SHA1),
        blob_before: None,
        blob_after: id(SHA1),
        commit: id(SHA1),
        branch: "hyper/propose/0193f1c2-7a4e-7d10-9b2c-3f5e6a7b8c9d".into(),
        proposed: true,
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
