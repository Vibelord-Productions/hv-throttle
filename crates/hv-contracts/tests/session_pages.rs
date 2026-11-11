//! WP-57: bounded session pages use the registry's existing identities.

use hv_contracts::ident::{BoundedVec, OPAQUE_MAX_BYTES, PAGE_MAX_ITEMS};
use hv_contracts::ports::identity::{SessionCursor, SessionPage, SessionUlid};

const PAGE: &str = include_str!("fixtures/ports/identity/page.json");

#[test]
fn session_page_wire_goldens_round_trip() {
    for fixture in [
        PAGE,
        include_str!("fixtures/ports/identity/page.end.json"),
        include_str!("fixtures/ports/identity/page.empty.json"),
    ] {
        let page: SessionPage = serde_json::from_str(fixture).unwrap();
        assert_eq!(serde_json::to_string(&page).unwrap(), fixture.trim());
    }
    let page: SessionPage = serde_json::from_str(PAGE).unwrap();
    assert_eq!(page.rows[0].registered_at_unix_ms, 1);
    assert_eq!(
        page.rows[0].alias.as_ref().unwrap().as_str(),
        "brisk-amber-lantern"
    );
}

#[test]
fn session_page_refused_fixtures() {
    for fixture in [
        include_str!("fixtures/ports/identity/refused/page.over_long.json"),
        include_str!("fixtures/ports/identity/refused/cursor.over_long.json"),
        include_str!("fixtures/ports/identity/refused/page.null.json"),
        include_str!("fixtures/ports/identity/refused/row.alias_null.json"),
        include_str!("fixtures/ports/identity/refused/row.name_null.json"),
        include_str!("fixtures/ports/identity/refused/page.unknown.json"),
        r#"{"rows":[],"next":""}"#,
    ] {
        assert!(serde_json::from_str::<SessionPage>(fixture).is_err());
    }
}

#[test]
fn session_page_accepts_exact_bounds_and_refuses_one_over() {
    let row = serde_json::from_str::<SessionPage>(PAGE).unwrap().rows[0].clone();
    let page = SessionPage {
        rows: BoundedVec::new(vec![row.clone(); PAGE_MAX_ITEMS]).unwrap(),
        next: Some(SessionCursor::new(&"a".repeat(OPAQUE_MAX_BYTES)).unwrap()),
    };
    let bytes = serde_json::to_vec(&page).unwrap();
    assert_eq!(serde_json::from_slice::<SessionPage>(&bytes).unwrap(), page);
    assert!(BoundedVec::<_, PAGE_MAX_ITEMS>::new(vec![row; PAGE_MAX_ITEMS + 1]).is_err());
    assert!(SessionCursor::new(&"a".repeat(OPAQUE_MAX_BYTES + 1)).is_err());
}

#[test]
fn registration_mint_time_is_the_ulid_timestamp() {
    for (ulid, time) in [
        ("00000000000000000000000000", 0),
        ("00000000010000000000000002", 1),
        ("00000000100000000000000000", 32),
        ("01ARZ3NDEKTSV4RRFFQ69G5FAV", 1_469_922_850_259),
        ("7ZZZZZZZZZ0000000000000000", 281_474_976_710_655),
    ] {
        assert_eq!(
            SessionUlid::parse(ulid).unwrap().registered_at_unix_ms(),
            time
        );
    }
}
