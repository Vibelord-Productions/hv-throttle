//! The device road on `hv-device.sock` (HVS-FR-06, HVS-FR-07): the documents of a pairing and of an opened
//! connection read their wire and refuse any other member; a secret is never printed whole; the refusals are
//! one closed list with their HTTP statuses.

use hv_contracts::device_socket::{
    AdmissionAnswer, AdmissionRequest, ClaimStatus, ClaimStatusRequest, ConfirmPairing,
    ConnectionOpened, DeviceBinding, DeviceLinkLevel, DeviceSocketFormError, DeviceSocketRefusal,
    DpopProof, DpopThumbprint, OneTimeReference, OpenConnection, PairingCheck, PairingClaim,
    PairingClaimed, PairingCode, PairingOffer, PairingQr, RelayAuthority,
    UNPAIR_CLOSES_WITHIN_MAX_MS, UNPAIR_PATH, UnpairAnswer, UnpairOutcome, UnpairRequest,
};
use hv_contracts::model::WireEnum;
use serde_json::{Value, json};

const THUMB: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
const CODE: &str = "7KQ4-M9TX";
const REFERENCE: &str = "ref_9f3c2a1b7d4e6f8091a2b3c4d5e6f708";

fn with(mut v: Value, key: &str, value: Value) -> Value {
    v[key] = value;
    v
}

fn offer() -> Value {
    json!({"code": CODE, "authority": "https://home.example.net:8443",
           "qr": "https://home.example.net:8443/pair#7KQ4-M9TX", "expires_at_ms": 1_795_000_000_000u64})
}
fn claim() -> Value {
    json!({"code": CODE, "thumbprint": THUMB})
}
fn binding() -> Value {
    json!({"device": "dev-1", "acts_for": {"kind": "person", "id": "local:1000", "org": "local"},
           "thumbprint": THUMB, "authority": "https://home.example.net:8443", "revision": 1})
}
fn opened() -> Value {
    json!({"reference": REFERENCE, "device": "dev-1", "session": "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA",
           "expires_at_ms": 1_795_000_060_000u64})
}

fn round_trip<T: serde::de::DeserializeOwned + serde::Serialize>(v: Value, what: &str) {
    let read: T = serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{what} reads: {e}"));
    assert_eq!(
        serde_json::to_value(&read).unwrap(),
        v,
        "{what} writes back the same members"
    );
}

#[test]
fn each_document_reads_its_wire_and_refuses_any_other_member() {
    round_trip::<PairingOffer>(offer(), "an offer");
    round_trip::<PairingClaim>(claim(), "a claim");
    round_trip::<DeviceBinding>(binding(), "a binding");
    round_trip::<ConnectionOpened>(opened(), "an opened connection");
    assert!(serde_json::from_value::<PairingOffer>(with(offer(), "device", json!("x"))).is_err());
    assert!(
        serde_json::from_value::<PairingClaim>(with(claim(), "proof", json!("a.b.c"))).is_err()
    );
    assert!(
        serde_json::from_value::<ConnectionOpened>(with(opened(), "grant", json!("drive")))
            .is_err()
    );
}

#[test]
fn a_binding_carries_no_rights_and_a_revision_from_one() {
    for (why, bad) in [
        ("a rights list", with(binding(), "grants", json!(["read"]))),
        ("a scope", with(binding(), "scope", json!("workspace"))),
        ("revision 0", with(binding(), "revision", json!(0))),
    ] {
        assert!(
            serde_json::from_value::<DeviceBinding>(bad).is_err(),
            "{why} must be refused"
        );
    }
}

#[test]
fn the_forms_refuse_what_they_must() {
    assert!(PairingCode::new(CODE).is_ok());
    for bad in [
        "",
        "7KQ4",
        "7kq4-m9tx",
        "7KQ4 M9TX",
        "7KQ4-M9TX-7KQ4-M9TX-7KQ4-M9TX-7KQ4",
        "7KQ4/M9TX",
    ] {
        assert_eq!(
            PairingCode::new(bad),
            Err(DeviceSocketFormError::Code),
            "{bad:?}"
        );
    }
    assert!(DpopThumbprint::new(THUMB).is_ok());
    for bad in [
        &THUMB[..42],
        &format!("{THUMB}A"),
        &THUMB.replace('-', "+"),
        "",
    ] {
        assert_eq!(
            DpopThumbprint::new(bad),
            Err(DeviceSocketFormError::Thumbprint),
            "{bad:?}"
        );
    }
    assert!(OneTimeReference::new(REFERENCE).is_ok());
    for bad in ["", "short", "ref with space", &"r".repeat(129)] {
        assert_eq!(
            OneTimeReference::new(bad),
            Err(DeviceSocketFormError::Reference),
            "{bad:?}"
        );
    }
    assert!(DpopProof::new("eyJhbGciOiJFUzI1NiJ9.eyJodG0iOiJQT1NUIn0.c2lnbmF0dXJl").is_ok());
    for bad in [
        "",
        "a.b",
        "a.b.c.d",
        "a..c",
        "a b.c.d",
        &format!("{}.b.c", "a".repeat(8192)),
    ] {
        assert_eq!(
            DpopProof::new(bad),
            Err(DeviceSocketFormError::Proof),
            "{bad:?}"
        );
    }
}

#[test]
fn a_code_a_reference_and_a_proof_are_never_printed_whole() {
    let code = PairingCode::new(CODE).expect("a code");
    let reference = OneTimeReference::new(REFERENCE).expect("a reference");
    let proof =
        DpopProof::new("eyJhbGciOiJFUzI1NiJ9.eyJodG0iOiJQT1NUIn0.c2lnbmF0dXJl").expect("a proof");
    for (printed, secret) in [
        (format!("{code:?}"), CODE),
        (format!("{reference:?}"), REFERENCE),
        (
            format!("{proof:?}"),
            "eyJhbGciOiJFUzI1NiJ9.eyJodG0iOiJQT1NUIn0.c2lnbmF0dXJl",
        ),
    ] {
        assert!(
            !printed.contains(secret),
            "{printed} must not print the secret"
        );
    }
}

// rocket-review's F1 on DS-1: the QR payload carries the code, so a document's Debug must print neither the
// code nor the reference whole.
#[test]
fn no_document_prints_a_code_or_a_reference_whole() {
    let offer: PairingOffer = serde_json::from_value(offer()).expect("an offer");
    let claim: PairingClaim = serde_json::from_value(claim()).expect("a claim");
    let opened: ConnectionOpened = serde_json::from_value(opened()).expect("an opening");
    for printed in [
        format!("{offer:?}"),
        format!("{claim:?}"),
        format!("{opened:?}"),
    ] {
        for secret in [CODE, "M9TX", REFERENCE] {
            assert!(
                !printed.contains(secret),
                "{printed} must not print {secret}"
            );
        }
    }
}

// The QR payload is the offer's own authority, `/pair#` and the offer's own
// code, nothing else (amend 2: the URL the phone scans).
#[test]
fn an_offer_refuses_a_qr_that_is_not_its_own_code() {
    for bad in [
        json!("hello"),
        json!("hypervibe-pair:7KQ4-M9TX"),
        json!("https://home.example.net:8443/pair#"),
        json!("https://home.example.net:8443/pair#7kq4-m9tx"),
        json!("https://home.example.net:8443/pair#AAAA-BBBB"),
        json!("https://home.example.net:8443/join#7KQ4-M9TX"),
        json!("https://other.example.net/pair#7KQ4-M9TX"),
    ] {
        let refused = serde_json::from_value::<PairingOffer>(with(offer(), "qr", bad.clone()));
        assert!(refused.is_err(), "{bad} must be refused");
    }
}

// The service mints an offer from its code and the person's address; the QR
// payload is made from them, never typed apart.
#[test]
fn an_offer_made_from_a_code_carries_that_code_as_its_qr() {
    let code = PairingCode::new(CODE).expect("a code");
    let authority = RelayAuthority::new("https://home.example.net:8443").expect("an authority");
    let made = PairingOffer::new(code.clone(), authority.clone(), 1_795_000_000_000);
    assert_eq!(made.qr, PairingQr::for_offer(&authority, &code));
    assert_eq!(serde_json::to_value(&made).expect("encode"), offer());
    assert_eq!(
        PairingQr::new("hypervibe-pair:7KQ4"),
        Err(DeviceSocketFormError::Qr)
    );
    assert!(!format!("{:?}", made.qr).contains(CODE));
}

#[test]
fn the_refusals_are_closed_words_in_this_order_with_their_status() {
    let words: Vec<(&str, u16)> = DeviceSocketRefusal::ALL
        .iter()
        .map(|w| (w.wire(), w.http_status()))
        .collect();
    assert_eq!(
        words,
        [
            ("code_unknown", 401),
            ("code_expired", 401),
            ("code_used", 401),
            ("code_attempts_exhausted", 410),
            ("dpop_missing", 401),
            ("dpop_invalid", 401),
            ("dpop_replayed", 401),
            ("token_invalid", 401),
            ("token_expired", 401),
            ("device_unknown", 401),
            ("device_paused", 403),
            ("device_revoked", 403),
            ("not_from_relay", 403),
            ("rate_limited", 429),
            ("reference_other_session", 403),
            ("pairing_rejected", 403),
            ("pairing_unconfirmed", 410),
            ("session_unknown", 404),
            ("store_unavailable", 503),
            ("answer_too_large", 500),
        ]
    );
    assert!(serde_json::from_value::<DeviceSocketRefusal>(json!("forbidden")).is_err());
}

// The coordinator's amendment of 21 November 2026: a connection's one-time
// reference is bound to the ONE session it opens, as well as to the device and
// its key; a reference presented for another session is refused by a closed
// word.
const SESSION: &str = "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA";

#[test]
fn an_opened_connection_names_the_one_session_it_opens() {
    let wire = with(opened(), "session", json!(SESSION));
    let opened: ConnectionOpened =
        serde_json::from_value(wire.clone()).expect("an opening names its session");
    assert_eq!(serde_json::to_value(&opened).expect("encode"), wire);
    assert!(!format!("{opened:?}").contains(REFERENCE));
}

#[test]
fn a_reference_for_another_session_is_refused_by_a_closed_word() {
    let word: DeviceSocketRefusal =
        serde_json::from_value(json!("reference_other_session")).expect("a closed word");
    assert_eq!(word.wire(), "reference_other_session");
    assert_eq!(word.http_status(), 403);
}

// The open request names the one session; it refuses any other member and a
// text that is not a session id. An opening without its session is refused.
#[test]
fn the_open_request_names_one_session_and_an_opening_must_carry_it() {
    let open: OpenConnection =
        serde_json::from_value(json!({"session": SESSION})).expect("an open request");
    assert_eq!(open.session.as_str(), SESSION);
    for bad in [
        json!({}),
        json!({"session": "not-a-session"}),
        json!({"session": SESSION, "lane": "l-1"}),
    ] {
        assert!(
            serde_json::from_value::<OpenConnection>(bad.clone()).is_err(),
            "{bad} must be refused"
        );
    }
    let mut without = opened();
    without
        .as_object_mut()
        .expect("an object")
        .remove("session");
    assert!(serde_json::from_value::<ConnectionOpened>(without).is_err());
}

// ------------------------------------------------- DS-1 amend 2 (F2, F3, F5, F7) and device admission

const AUTHORITY: &str = "https://home.example.net:8443";

fn offer_v2() -> Value {
    json!({"code": CODE, "authority": AUTHORITY, "qr": format!("{AUTHORITY}/pair#{CODE}"),
           "expires_at_ms": 1_795_000_000_000u64})
}

#[test]
fn an_offer_names_the_authority_the_phone_pins_and_its_qr_is_that_url() {
    let offer: PairingOffer =
        serde_json::from_value(offer_v2()).expect("an offer with its authority");
    assert_eq!(serde_json::to_value(&offer).expect("encode"), offer_v2());
    assert!(!format!("{offer:?}").contains(CODE));
    for bad in [
        "http://home.example.net",
        "https://Home.example.net",
        "https://home.example.net:443",
        "https://home.example.net/",
        "https://user@home.example.net",
        "https://home.example.net?x=1",
        "https://",
        "https://h\u{43e}me.example.net",
    ] {
        let wire = with(
            with(offer_v2(), "authority", json!(bad)),
            "qr",
            json!(format!("{bad}/pair#{CODE}")),
        );
        assert!(
            serde_json::from_value::<PairingOffer>(wire).is_err(),
            "{bad} must be refused"
        );
    }
    let other = with(
        offer_v2(),
        "qr",
        json!(format!("https://other.example.net/pair#{CODE}")),
    );
    assert!(
        serde_json::from_value::<PairingOffer>(other).is_err(),
        "another authority's qr"
    );
}

#[test]
fn a_claim_answers_pending_and_the_phone_learns_the_outcome_by_status() {
    let claim = json!({"code": CODE, "thumbprint": THUMB, "name": "Anna's phone"});
    let read: PairingClaim = serde_json::from_value(claim.clone()).expect("a claim with a name");
    assert_eq!(serde_json::to_value(&read).expect("encode"), claim);
    let claimed = json!({"device": "dev-1", "check": "NzbL sXh8 uDCc", "authority": AUTHORITY,
                         "confirm_by_ms": 1_795_000_000_000u64});
    let read: PairingClaimed = serde_json::from_value(claimed.clone()).expect("a pending claim");
    assert_eq!(serde_json::to_value(&read).expect("encode"), claimed);
    let binding = json!({"device": "dev-1", "acts_for": {"kind": "person", "id": "local:1000", "org": "local"},
                         "thumbprint": THUMB, "authority": AUTHORITY, "revision": 1});
    for answer in [
        json!({"state": "pending", "confirm_by_ms": 1_795_000_000_000u64}),
        json!({"state": "active", "binding": binding}),
        json!({"state": "refused", "reason": "pairing_rejected"}),
        json!({"state": "refused", "reason": "pairing_unconfirmed"}),
    ] {
        let read: ClaimStatus = serde_json::from_value(answer.clone()).expect("a status answer");
        assert_eq!(serde_json::to_value(&read).expect("encode"), answer);
    }
    let ask: ClaimStatusRequest =
        serde_json::from_value(json!({"device": "dev-1"})).expect("a status ask");
    assert_eq!(
        serde_json::to_value(&ask).expect("encode"),
        json!({"device": "dev-1"})
    );
    let confirm: ConfirmPairing =
        serde_json::from_value(json!({"device": "dev-1", "matches": true}))
            .expect("a confirmation");
    assert_eq!(
        serde_json::to_value(&confirm).expect("encode"),
        json!({"device": "dev-1", "matches": true})
    );
    for (word, status) in [("pairing_rejected", 403), ("pairing_unconfirmed", 410)] {
        let refusal: DeviceSocketRefusal =
            serde_json::from_value(json!(word)).expect("a closed word");
        assert_eq!(refusal.http_status(), status, "{word}");
    }
}

#[test]
fn the_engine_admits_a_hellos_reference_and_readmits_it_by_its_admission() {
    let admit = json!({"schema": "hypervibe.device-admission/1", "op": "admit", "reference": REFERENCE,
                       "session": SESSION, "proof": "eyJhbGciOiJFUzI1NiJ9.eyJodG0iOiJHRVQifQ.c2ln"});
    let readmit =
        json!({"schema": "hypervibe.device-admission/1", "op": "readmit", "admission": "adm-1"});
    for request in [admit.clone(), readmit] {
        let read: AdmissionRequest = serde_json::from_value(request.clone()).expect("a request");
        assert_eq!(serde_json::to_value(&read).expect("encode"), request);
    }
    let read: AdmissionRequest = serde_json::from_value(admit).expect("an admit");
    let printed = format!("{read:?}");
    assert!(
        !printed.contains(REFERENCE) && !printed.contains("c2ln"),
        "{printed}"
    );
    for answer in [
        json!({"schema": "hypervibe.device-admission/1", "outcome": "admitted", "admission": "adm-1",
               "device": "dev-1", "acts_for": {"kind": "person", "id": "local:1000", "org": "local"},
               "expires_at_ms": 1_795_000_060_000u64}),
        json!({"schema": "hypervibe.device-admission/1", "outcome": "refused", "reason": "token_expired"}),
        json!({"schema": "hypervibe.device-admission/1", "outcome": "unavailable"}),
    ] {
        let read: AdmissionAnswer = serde_json::from_value(answer.clone()).expect("an answer");
        assert_eq!(serde_json::to_value(&read).expect("encode"), answer);
    }
    for bad in [
        json!({"schema": "hypervibe.device-admission/2", "op": "readmit", "admission": "adm-1"}),
        json!({"schema": "hypervibe.device-admission/1", "op": "renew", "admission": "adm-1"}),
        json!({"schema": "hypervibe.device-admission/1", "op": "readmit", "admission": "adm-1", "grants": []}),
    ] {
        assert!(
            serde_json::from_value::<AdmissionRequest>(bad.clone()).is_err(),
            "{bad}"
        );
    }
    assert!(
        serde_json::from_value::<AdmissionAnswer>(json!({"schema": "hypervibe.device-admission/1",
        "outcome": "refused", "reason": "unavailable"}))
        .is_err(),
        "unavailable is no refusal word"
    );
}

// F7: the check value is the first 12 characters of the key's thumbprint, in
// three groups of four; RFC 7638's example key gives "NzbL sXh8 uDCc" (the
// vector hyper-swift copies). An offer made from a code and an authority
// carries their URL.
#[test]
fn the_check_value_and_the_offers_url_have_one_rule_each() {
    let thumb = DpopThumbprint::new(THUMB).expect("a thumbprint");
    assert_eq!(PairingCheck::of(&thumb).as_str(), "NzbL sXh8 uDCc");
    assert!(PairingCheck::new("NzbLsXh8uDCc").is_err());
    let code = PairingCode::new(CODE).expect("a code");
    let authority = RelayAuthority::new(AUTHORITY).expect("an authority");
    let offer = PairingOffer::new(code.clone(), authority.clone(), 1_795_000_000_000);
    assert_eq!(offer.qr, PairingQr::for_offer(&authority, &code));
    assert_eq!(serde_json::to_value(&offer).expect("encode"), offer_v2());
    for good in [
        "https://home.example.net",
        "https://10.0.0.7:8443",
        "https://[fd00::7]:8443",
        "https://xn--hme-1na.example",
    ] {
        assert!(RelayAuthority::new(good).is_ok(), "{good}");
    }
    for bad in [
        "https://home.example.net:0443",
        "https://-home.example.net",
        "https://home..net",
        "https://[FD00::7]",
    ] {
        assert_eq!(
            RelayAuthority::new(bad),
            Err(DeviceSocketFormError::Authority),
            "{bad}"
        );
    }
}

// rocket-review's D1 (the coordinator: both checks): one closed word answers
// a session that does not exist and one whose person is not the binding's, so
// the answer never tells which; 404, as "no such session" reads.
#[test]
fn a_session_not_of_the_bindings_person_reads_as_unknown() {
    let word: DeviceSocketRefusal =
        serde_json::from_value(json!("session_unknown")).expect("a closed word");
    assert_eq!(word.http_status(), 404);
    let answer = json!({"schema": "hypervibe.device-admission/1", "outcome": "refused", "reason": "session_unknown"});
    let read: AdmissionAnswer =
        serde_json::from_value(answer.clone()).expect("an admission refusal");
    assert_eq!(serde_json::to_value(&read).expect("encode"), answer);
}

/// The converse level (the coordinator's ruling; integration's absent-only spelling): an admitted answer without
/// `level` reads read_only and keeps its bytes; `converse` reads converse; a present `read_only`, `null` or
/// another word is refused.
#[test]
fn the_admitted_answers_level_is_absent_only_and_present_only_as_converse() {
    let admitted = |level: Option<serde_json::Value>| {
        let mut answer = json!({"schema": "hypervibe.device-admission/1", "outcome": "admitted",
            "admission": "adm-1", "device": "dev-1",
            "acts_for": {"kind": "person", "id": "local:1000", "org": "local"},
            "expires_at_ms": 1_795_000_060_000u64});
        if let Some(level) = level {
            answer["level"] = level;
        }
        answer
    };
    let absent: Result<AdmissionAnswer, _> = serde_json::from_value(admitted(None));
    let converse: Result<AdmissionAnswer, _> =
        serde_json::from_value(admitted(Some(json!("converse"))));
    let read = [
        absent.as_ref().ok().and_then(AdmissionAnswer::link_level),
        converse.as_ref().ok().and_then(AdmissionAnswer::link_level),
    ];
    let bytes_kept = absent
        .as_ref()
        .ok()
        .map(|answer| serde_json::to_value(answer).expect("encode") == admitted(None))
        == Some(true)
        && converse.as_ref().ok().map(|answer| {
            serde_json::to_value(answer).expect("encode") == admitted(Some(json!("converse")))
        }) == Some(true);
    let refused: Vec<bool> = [json!(null), json!("read_only"), json!("drive")]
        .into_iter()
        .map(|level| serde_json::from_value::<AdmissionAnswer>(admitted(Some(level))).is_err())
        .collect();
    assert!(
        read == [
            Some(DeviceLinkLevel::ReadOnly),
            Some(DeviceLinkLevel::Converse)
        ] && bytes_kept
            && refused == [true, true, true],
        "OBSERVED the levels read {read:?}, bytes kept: {bytes_kept}, null / read_only / drive refused: {refused:?}; EXPECTED read_only then converse, both kept, all three refused"
    );
}

/// The device road's names, which the service and the relay both read (integration's ruling of 22 November 2026,
/// LNS-FR-46 member R-e): pinned letter for letter, so neither side drifts from the other.
#[test]
fn the_device_roads_names_are_pinned_letter_for_letter() {
    use hv_contracts::device_socket::{
        CLAIM_PATH, CLAIM_STATUS_PATH, DEVICE_BODY_MAX_BYTES, DEVICE_SOCKET_PATH, OPEN_PATH,
        UNPAIR_PATH,
    };
    assert_eq!(DEVICE_SOCKET_PATH, "run/hypervibe-service/hv-device.sock");
    assert_eq!(CLAIM_PATH, "/api/device/v1/claim");
    assert_eq!(CLAIM_STATUS_PATH, "/api/device/v1/claim-status");
    assert_eq!(OPEN_PATH, "/api/device/v1/open");
    assert_eq!(UNPAIR_PATH, "/api/device/v1/unpair");
    assert_eq!(DEVICE_BODY_MAX_BYTES, 65_536);
}

/// AV-G9's two relay reads (the route shape taken by hypervibe-service and integration, 23 November 2026): the
/// paths the relay forwards and the media types it compares exactly, pinned letter for letter as the registry rows
/// spell them (0.17.16 for the sessions read, 0.17.20 for the settings read).
#[test]
fn the_relay_reads_names_are_pinned_letter_for_letter() {
    use hv_contracts::device_socket::{
        DEVICE_REFUSAL_MEDIA_TYPE, SESSIONS_PATH, SESSIONS_RELAY_MEDIA_TYPE, SETTINGS_PATH,
        SETTINGS_RELAY_MEDIA_TYPE,
    };
    assert_eq!(SESSIONS_PATH, "/api/device/v1/sessions");
    assert_eq!(SETTINGS_PATH, "/api/device/v1/settings");
    assert_eq!(
        SESSIONS_RELAY_MEDIA_TYPE,
        "application/vnd.hypervibe.sessions-relay.v1+json"
    );
    assert_eq!(
        SETTINGS_RELAY_MEDIA_TYPE,
        "application/vnd.hypervibe.settings-relay.v1+json"
    );
    assert_eq!(
        DEVICE_REFUSAL_MEDIA_TYPE,
        "application/vnd.throttle.refusal.v1+json"
    );
}

// DS-1 amend 3 (row sd-self-revoke-route; integration's admission of 22 November 2026): a phone's own unpair.

#[test]
fn an_unpair_names_its_path_and_its_request_has_no_member() {
    assert_eq!(UNPAIR_PATH, "/api/device/v1/unpair");
    assert_eq!(
        serde_json::from_value::<UnpairRequest>(json!({})).ok(),
        Some(UnpairRequest {})
    );
    for not_an_object in [json!([]), json!(null), json!("x"), json!(1)] {
        assert!(
            serde_json::from_value::<UnpairRequest>(not_an_object.clone()).is_err(),
            "an unpair request is an empty object, not {not_an_object}"
        );
    }
    for member in ["device", "session", "key", "thumbprint"] {
        assert!(
            serde_json::from_value::<UnpairRequest>(json!({ member: "x" })).is_err(),
            "an unpair request takes no {member}"
        );
    }
}

#[test]
fn an_unpair_answer_says_removed_within_its_bound_and_refuses_past_it() {
    assert_eq!(UNPAIR_CLOSES_WITHIN_MAX_MS, 60_000);
    let answer = UnpairAnswer::removed(30_000).expect("within the bound");
    assert_eq!(answer.outcome(), UnpairOutcome::Removed);
    assert_eq!(answer.closes_within_ms(), 30_000);
    assert!(
        UnpairAnswer::removed(60_001).is_err(),
        "the constructor refuses past the bound"
    );
    assert!(UnpairAnswer::removed(60_000).is_ok());
    assert_eq!(
        serde_json::to_value(answer).ok(),
        Some(json!({"outcome": "removed", "closes_within_ms": 30_000}))
    );
    assert!(
        serde_json::from_value::<UnpairAnswer>(
            json!({"outcome": "removed", "closes_within_ms": 60_000})
        )
        .is_ok()
    );
    assert!(
        serde_json::from_value::<UnpairAnswer>(
            json!({"outcome": "removed", "closes_within_ms": 60_001})
        )
        .is_err(),
        "past the bound is refused"
    );
    assert!(
        serde_json::from_value::<UnpairAnswer>(json!({"outcome": "kept", "closes_within_ms": 1}))
            .is_err()
    );
}
