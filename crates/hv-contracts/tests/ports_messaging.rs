//! Spec B section 1.3: the generic inbox's values. A lane address follows
//! the W15 grammar and is never a session alias (harness model HC-5 item 8);
//! the dispositions and cancel reasons are the contract value
//! `inbox.disposition` (PRD RKT-RT-2, RKT-RT-14).

mod contract_values;

use contract_values::{list, set, variant_name};
use hv_contracts::ident::Generation;
use hv_contracts::ports::messaging::{
    InboxCancelReason, InboxDelivery, InboxDisposition, InboxOutcome, InboxRefusal, LaneAddress,
};

#[test]
fn lane_addresses_follow_the_w15_grammar() {
    for good in ["hypervibe.rocket", "@board.slug-2", "a.b", "0.lane-9"] {
        let address = LaneAddress::parse(good).unwrap_or_else(|_| panic!("{good}"));
        assert_eq!(address.as_str(), good.trim_start_matches('@'));
    }
    let longest = format!("b.{}", "s".repeat(64));
    assert!(LaneAddress::parse(&longest).is_ok());
    let too_long = format!("b.{}", "s".repeat(65));
    for bad in [
        "",
        "@",
        "board",
        "Board.slug",
        "board.slug.extra",
        "board..x",
        "-board.slug",
        "board.-slug",
        "@@board.slug",
        "board.sl_ug",
        too_long.as_str(),
    ] {
        assert!(LaneAddress::parse(bad).is_err(), "{bad:?} parsed");
    }
}

#[test]
fn a_session_alias_or_native_id_is_never_a_lane_address() {
    for alias in ["brisk-amber-lantern", "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA"] {
        let refused = LaneAddress::parse(alias).unwrap_err();
        assert_eq!(refused.to_string(), "not a valid lane address");
    }
}

#[test]
fn lane_addresses_decode_through_their_grammar() {
    let address: LaneAddress = serde_json::from_str("\"@hypervibe.rocket\"").unwrap();
    assert_eq!(address.as_str(), "hypervibe.rocket");
    assert_eq!(
        serde_json::to_string(&address).unwrap(),
        "\"hypervibe.rocket\""
    );
    assert!(serde_json::from_str::<LaneAddress>("\"brisk-amber-lantern\"").is_err());
}

#[test]
fn dispositions_are_the_contract_value() {
    let all = [
        InboxDisposition::Queued,
        InboxDisposition::Taken,
        InboxDisposition::Absorbed,
        InboxDisposition::Delivered,
        InboxDisposition::Cancelled,
        InboxDisposition::Requeued,
    ];
    let names: Vec<String> = all.iter().map(variant_name).collect();
    assert_eq!(names, list("inbox.disposition", "values"));
    let terminal: Vec<String> = all
        .iter()
        .filter(|disposition| disposition.is_terminal())
        .map(variant_name)
        .collect();
    assert_eq!(set(&terminal), set(&list("inbox.disposition", "terminal")));
    let reasons: Vec<String> = [
        InboxCancelReason::User,
        InboxCancelReason::Expired,
        InboxCancelReason::Revoked,
        InboxCancelReason::Closed,
    ]
    .iter()
    .map(variant_name)
    .collect();
    assert_eq!(reasons, list("inbox.disposition", "cancel_reasons"));
}

#[test]
fn the_inbox_result_is_tagged_by_outcome() {
    let accepted = serde_json::to_value(InboxOutcome::Accepted).unwrap();
    assert_eq!(accepted, serde_json::json!({ "outcome": "accepted" }));
    let refused = serde_json::to_value(InboxOutcome::Refused {
        reason: InboxRefusal::QueueFull,
    })
    .unwrap();
    assert_eq!(
        refused,
        serde_json::json!({ "outcome": "refused", "reason": "queue_full" })
    );
    // An append the context store cannot commit refuses the delivery, so
    // `accepted` is always durable (HC-4 item 2).
    let unavailable = serde_json::to_value(InboxOutcome::Refused {
        reason: InboxRefusal::StoreUnavailable,
    })
    .unwrap();
    assert_eq!(
        unavailable,
        serde_json::json!({ "outcome": "refused", "reason": "store_unavailable" })
    );
    // The same message id with other content (lock item L18).
    let conflict = serde_json::to_value(InboxOutcome::Refused {
        reason: InboxRefusal::OperationConflict,
    })
    .unwrap();
    assert_eq!(
        conflict,
        serde_json::json!({ "outcome": "refused", "reason": "operation_conflict" })
    );
    let delivery = InboxDelivery {
        message_id: "m-1".to_owned(),
        from: LaneAddress::parse("hypervibe.coordinator").unwrap(),
        purpose: "fyi".to_owned(),
        text: "the base moved".to_owned(),
        ttl_ms: Some(60),
        expected_native_generation: Generation(1),
    };
    let json = serde_json::to_string(&delivery).unwrap();
    assert_eq!(
        serde_json::from_str::<InboxDelivery>(&json).unwrap(),
        delivery
    );
}

#[test]
fn inbox_delivery_uses_only_millisecond_ttl_on_the_wire() {
    let fixture = serde_json::json!({
        "message_id": "m-ttl",
        "from": "hypervibe.reviewer",
        "purpose": "review",
        "text": "Review the diff.",
        "ttl_ms": 123,
        "expected_native_generation": 1
    });
    let delivery: InboxDelivery = serde_json::from_value(fixture.clone()).unwrap();
    assert_eq!(delivery.ttl_ms, Some(123));
    assert_eq!(serde_json::to_value(delivery).unwrap(), fixture);
    // Sabotage: the old seconds member must not silently become an
    // unbounded delivery or be interpreted as milliseconds.
    let mut seconds = fixture;
    let object = seconds.as_object_mut().unwrap();
    object.remove("ttl_ms");
    object.insert("ttl_s".to_owned(), serde_json::json!(123));
    assert!(serde_json::from_value::<InboxDelivery>(seconds).is_err());
}
