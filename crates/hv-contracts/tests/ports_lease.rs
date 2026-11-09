//! The typed credential lease port: closed scope/state/reason words, typed
//! TTL defaults and bounds, metadata-only records, redaction and page limits.

use std::fs;
use std::path::PathBuf;

use hv_contracts::ident::{Id, PAGE_MAX_ITEMS};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::lease::{
    AuthorityRef, LeasePage, LeasePageBound, LeaseRecord, LeaseRefusal, LeaseRevokeReason,
    LeaseScope, LeaseState, LeaseTimestamp, LeaseTtl, Redacted, LEASE_DEFAULT_TTL_SECS,
    LEASE_MAX_TTL_SECS,
};
use hv_contracts::tools::secret::LeaseId;

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ports/lease")
        .join(name);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .trim_end_matches('\n')
        .to_owned()
}

#[test]
fn golden_record_and_page_round_trip_byte_for_byte() {
    let record: LeaseRecord = serde_json::from_str(&fixture("record.active.json")).unwrap();
    assert_eq!(record.scope, LeaseScope::Workspace);
    assert_eq!(record.state, LeaseState::Active);
    assert_eq!(record.material, Redacted::new());
    assert_eq!(
        serde_json::to_string(&record).unwrap(),
        fixture("record.active.json")
    );

    let page: LeasePage = serde_json::from_str(&fixture("page.one.json")).unwrap();
    assert_eq!(page.leases.len(), 1);
    assert_eq!(
        serde_json::to_string(&page).unwrap(),
        fixture("page.one.json")
    );
}

#[test]
fn closed_words_and_unknowns_are_pinned() {
    assert_eq!(LeaseScope::ALL.len(), 3);
    assert_eq!(LeaseState::ALL.len(), 3);
    assert_eq!(LeaseRevokeReason::ALL.len(), 5);
    assert_eq!(LeaseScope::Workspace.wire(), "workspace");
    assert_eq!(LeaseState::Revoked.wire(), "revoked");
    assert_eq!(LeaseRevokeReason::Security.wire(), "security");
    assert!(serde_json::from_str::<LeaseScope>(&fixture("refused/unknown_scope.json")).is_err());
    assert!(serde_json::from_str::<LeaseState>(&fixture("refused/unknown_state.json")).is_err());
}

#[test]
fn ttl_default_max_and_over_max_refusal_are_typed() {
    assert_eq!(LEASE_DEFAULT_TTL_SECS, 600);
    assert_eq!(LEASE_MAX_TTL_SECS, 600);
    assert_eq!(LeaseTtl::resolve(None).unwrap(), LeaseTtl::DEFAULT);
    assert_eq!(
        LeaseTtl::resolve(Some(LeaseTtl::seconds(0))).unwrap(),
        LeaseTtl::DEFAULT
    );
    assert_eq!(
        LeaseTtl::resolve(Some(LeaseTtl::MAX)).unwrap(),
        LeaseTtl::MAX
    );
    assert!(matches!(
        serde_json::from_str::<LeaseTtl>(&fixture("refused/ttl_over_max.json"))
            .ok()
            .and_then(|ttl| LeaseTtl::resolve(Some(ttl)).err()),
        Some(LeaseRefusal::TtlOverMaximum { .. })
    ));
    assert_eq!(LeaseTtl::MAX.clamp(900), LEASE_MAX_TTL_SECS);
    assert_eq!(LeaseTtl::MAX.clamp(30), 30);
}

#[test]
fn material_is_a_non_serializable_redacted_marker() {
    let marker = Redacted::new();
    assert_eq!(format!("{marker:?}"), "<redacted>");
    let authority: AuthorityRef =
        PrincipalRef::new(PrincipalKind::Person, "person-1", "org-1").unwrap();
    let record = LeaseRecord {
        lease_id: LeaseId(hv_contracts::ident::Token::new("lease-1").unwrap()),
        record_id: Id::new("secret-1").unwrap(),
        authority,
        scope: LeaseScope::Coordinator,
        issued_at: LeaseTimestamp::unix_seconds(10),
        expires_at: LeaseTimestamp::unix_seconds(20),
        state: LeaseState::Active,
        material: marker,
    };
    let encoded = serde_json::to_string(&record).unwrap();
    assert!(!encoded.contains("material"));
    assert!(!encoded.contains("redacted"));
}

#[test]
fn page_bound_refuses_zero_and_over_max() {
    assert!(LeasePageBound::new(0).is_err());
    assert!(LeasePageBound::new((PAGE_MAX_ITEMS + 1) as u32).is_err());
    assert_eq!(LeasePageBound::new(1).unwrap().get(), 1);
    assert_eq!(
        LeasePageBound::new(PAGE_MAX_ITEMS as u32).unwrap().get(),
        PAGE_MAX_ITEMS as u32
    );
}
