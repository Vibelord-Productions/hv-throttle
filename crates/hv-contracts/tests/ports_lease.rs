//! The typed credential lease port: closed scope/state/reason words, typed
//! TTL defaults and bounds, metadata-only records, redaction and page limits.

use std::fs;
use std::path::PathBuf;

use hv_contracts::ident::{Id, PAGE_MAX_ITEMS};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::lease::{
    AuthorityRef, LEASE_DEFAULT_TTL, LEASE_TTL_CEILING, LeaseLimits, LeasePage, LeasePageBound,
    LeaseRecord, LeaseRefusal, LeaseRevokeReason, LeaseScope, LeaseState, LeaseTtl, Redacted,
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
    assert_eq!(record.issued_at_unix_ms, 1_700_000_000_000);
    assert_eq!(record.expires_at_unix_ms, 1_700_000_600_000);
    assert_eq!(
        serde_json::to_string(&record).unwrap(),
        fixture("record.active.json")
    );

    let page: LeasePage = serde_json::from_str(&fixture("page.one.json")).unwrap();
    assert_eq!(page.leases.len(), 1);
    let old_names = fixture("record.active.json")
        .replace("issued_at_unix_ms", "issued_at")
        .replace("expires_at_unix_ms", "expires_at");
    assert!(serde_json::from_str::<LeaseRecord>(&old_names).is_err());
    assert_eq!(
        serde_json::to_string(&page).unwrap(),
        fixture("page.one.json")
    );
}

#[test]
fn closed_words_and_unknowns_are_pinned() {
    fn sorted(mut words: Vec<&str>) -> Vec<&str> {
        words.sort_unstable();
        words
    }
    assert_eq!(
        sorted(LeaseScope::ALL.iter().map(|v| v.wire()).collect()),
        ["coordinator", "fleet", "workspace"]
    );
    assert_eq!(
        sorted(LeaseState::ALL.iter().map(|v| v.wire()).collect()),
        ["active", "expired", "revoked"]
    );
    assert_eq!(
        sorted(LeaseRevokeReason::ALL.iter().map(|v| v.wire()).collect()),
        ["expired", "operator", "requested", "security", "superseded"]
    );
    assert_eq!(LeaseScope::Workspace.wire(), "workspace");
    assert_eq!(LeaseState::Revoked.wire(), "revoked");
    assert_eq!(LeaseRevokeReason::Security.wire(), "security");
    assert!(serde_json::from_str::<LeaseScope>(&fixture("refused/unknown_scope.json")).is_err());
    assert!(serde_json::from_str::<LeaseState>(&fixture("refused/unknown_state.json")).is_err());
}

#[test]
fn ttl_ceiling_and_over_ceiling_refusal_are_typed() {
    assert_eq!(LEASE_TTL_CEILING.as_secs(), 28_800);
    let limits = LeaseLimits::new(None, LEASE_TTL_CEILING).unwrap();
    assert_eq!(
        limits.resolve(Some(LEASE_TTL_CEILING)).unwrap(),
        LEASE_TTL_CEILING
    );
    let over = serde_json::from_str::<LeaseTtl>(&fixture("refused/ttl_over_max.json")).unwrap();
    assert_eq!(over.as_secs(), 28_801);
    let refusal = LeaseRefusal::TtlOverMaximum {
        requested: over,
        maximum: LEASE_TTL_CEILING,
    };
    assert_eq!(LeaseTtl::resolve(Some(over)), Err(refusal.clone()));
    assert_eq!(limits.resolve(Some(over)), Err(refusal));
}

#[test]
fn provider_limits_refuse_a_max_above_the_ceiling_or_default_above_max() {
    let over = LeaseTtl::seconds(28_801);
    assert_eq!(
        LeaseLimits::new(None, over),
        Err(LeaseRefusal::InvalidLimits {
            default: LEASE_DEFAULT_TTL,
            max: over
        })
    );
    assert!(matches!(
        LeaseLimits::new(Some(LeaseTtl::seconds(601)), LeaseTtl::seconds(600)),
        Err(LeaseRefusal::InvalidLimits { .. })
    ));
    // Implementors can supply a literal; resolution still validates it.
    let invalid = LeaseLimits {
        default: LEASE_DEFAULT_TTL,
        max: over,
    };
    assert!(matches!(
        invalid.resolve(None),
        Err(LeaseRefusal::InvalidLimits { .. })
    ));
}

#[test]
fn undeclared_provider_default_is_fifteen_minutes() {
    assert_eq!(LEASE_DEFAULT_TTL.as_secs(), 900);
    let limits = LeaseLimits::new(None, LEASE_TTL_CEILING).unwrap();
    assert_eq!(limits.default, LEASE_DEFAULT_TTL);
    assert_eq!(limits.resolve(None).unwrap().as_secs(), 900);
    assert_eq!(
        limits
            .resolve(Some(LeaseTtl::seconds(0)))
            .unwrap()
            .as_secs(),
        900
    );
    let declared =
        LeaseLimits::new(Some(LeaseTtl::seconds(1_200)), LeaseTtl::seconds(1_800)).unwrap();
    assert_eq!(declared.resolve(None).unwrap().as_secs(), 1_200);
    assert_eq!(
        declared
            .resolve(Some(LeaseTtl::seconds(30)))
            .unwrap()
            .as_secs(),
        30
    );
}

#[test]
fn provider_maximum_is_granted_and_one_second_over_is_refused() {
    for (default, maximum) in [(1_200, 1_800), (600, 600)] {
        let maximum = LeaseTtl::seconds(maximum);
        let limits = LeaseLimits::new(Some(LeaseTtl::seconds(default)), maximum).unwrap();
        assert_eq!(limits.resolve(None).unwrap().as_secs(), default);
        assert_eq!(
            limits
                .resolve(Some(LeaseTtl::seconds(0)))
                .unwrap()
                .as_secs(),
            default
        );
        assert_eq!(limits.resolve(Some(maximum)), Ok(maximum));
        for requested in [LeaseTtl::seconds(maximum.as_secs() + 1), LEASE_TTL_CEILING] {
            assert_eq!(
                limits.resolve(Some(requested)),
                Err(LeaseRefusal::TtlOverMaximum { requested, maximum })
            );
        }
        let requested = LeaseTtl::seconds(LEASE_TTL_CEILING.as_secs() + 1);
        assert_eq!(
            limits.resolve(Some(requested)),
            Err(LeaseRefusal::TtlOverMaximum {
                requested,
                maximum: LEASE_TTL_CEILING,
            })
        );
    }
}

#[test]
fn material_is_a_non_serializable_redacted_marker() {
    let marker = Redacted::new();
    assert_eq!(
        format!("{marker:?}"),
        hv_contracts::ports::secrets::REDACTED
    );
    let authority: AuthorityRef =
        PrincipalRef::new(PrincipalKind::Person, "person-1", "org-1").unwrap();
    let record = LeaseRecord {
        lease_id: LeaseId(hv_contracts::ident::Token::new("lease-1").unwrap()),
        record_id: Id::new("secret-1").unwrap(),
        authority,
        scope: LeaseScope::Coordinator,
        issued_at_unix_ms: 10_000,
        expires_at_unix_ms: 20_000,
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
