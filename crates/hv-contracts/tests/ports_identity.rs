//! Spec B section 1.4 test 5: the session identities' grammars (PRD section
//! 5B.19, RKT-CM-8; harness model HC-5 items 7 and 8) and the
//! metadata-only observation (DM-SESSION-OBSERVATION).

mod contract_values;

use std::collections::BTreeSet;

use contract_values::keys_of;
use hv_contracts::ident::Generation;
use hv_contracts::ports::identity::{
    CanonicalWorkspaceRoot, CustomName, IdentityError, LANES_WORKSPACE_ID_MAX_BYTES,
    LanesWorkspaceId, NativeSessionId, ObservationKind, SessionAlias, SessionObservation,
    SessionRef, SessionRegistration, SessionUlid, ThreadReport, WORKSPACE_ROOT_MAX_BYTES,
};
use hv_contracts::ports::messaging::LaneAddress;

const NATIVE: &str = "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA";

#[test]
fn native_session_ids_follow_the_registered_grammar() {
    assert_eq!(NativeSessionId::parse(NATIVE).unwrap().as_str(), NATIVE);
    let body = &NATIVE[3..];
    for bad in [
        "rk_01jc3x9v8q7m5n4p2r1t0w6yza".to_owned(),
        format!("rk_{}", &body[..25]),
        format!("rk_{body}A"),
        format!("rk_{}I", &body[..25]),
        format!("rk_{}L", &body[..25]),
        format!("rk_{}O", &body[..25]),
        format!("rk_{}U", &body[..25]),
        format!("rk_{}-", &body[..25]),
        format!("rk-{body}"),
        body.to_owned(),
        String::new(),
    ] {
        assert!(NativeSessionId::parse(&bad).is_err(), "{bad:?} parsed");
    }
    assert!(serde_json::from_str::<NativeSessionId>("\"rk_short\"").is_err());
}

#[test]
fn ulids_are_crockford() {
    assert!(SessionUlid::parse("01JC3X9V8Q7M5N4P2R1T0W6YZA").is_ok());
    assert!(SessionUlid::parse("01JC3X9V8Q7M5N4P2R1T0W6YZ").is_err());
    assert!(SessionUlid::parse("01JC3X9V8Q7M5N4P2R1T0W6YZI").is_err());
}

#[test]
fn aliases_are_three_lowercase_words() {
    assert!(SessionAlias::parse("brisk-amber-lantern").is_ok());
    // The word bounds are inclusive: three and twelve letters pass.
    assert!(SessionAlias::parse("abc-defghijklmno-xyz").is_ok());
    for bad in [
        "@board.slug",
        "brisk-amber",
        "brisk-amber-lantern-four",
        "Brisk-amber-lantern",
        "br-amber-lantern",
        "brisk-amber-lanternlanterns",
        "brisk_amber_lantern",
        "brisk-amber-lantern2",
    ] {
        assert!(SessionAlias::parse(bad).is_err(), "{bad:?} parsed");
    }
}

#[test]
fn an_alias_is_never_a_lane_address_and_a_name_never_starts_with_at() {
    assert!(LaneAddress::parse("brisk-amber-lantern").is_err());
    assert!(CustomName::parse("@x").is_err());
    assert!(CustomName::parse("").is_err());
    assert!(CustomName::parse("Release review").is_ok());
    assert!(CustomName::parse(&"n".repeat(64)).is_ok());
    assert!(CustomName::parse(&"n".repeat(65)).is_err());
    assert!(CustomName::parse("line\nbreak").is_err());
}

#[test]
fn observations_carry_no_content() {
    let observation = SessionObservation {
        native_session_id: NativeSessionId::parse(NATIVE).unwrap(),
        generation: Generation(2),
        kind: ObservationKind::TurnCompleted,
        at_unix_ms: 1_762_610_460_000,
        turn: None,
    };
    let keys = keys_of(&observation);
    for content in ["text", "content", "prompt"] {
        assert!(!keys.contains(content), "an observation carries {content}");
    }
    let expected: BTreeSet<String> = ["native_session_id", "generation", "kind", "at_unix_ms"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(keys, expected);
    let json = serde_json::to_value(&observation).unwrap();
    assert_eq!(json["kind"], "turn_completed");
}

#[test]
fn references_are_tagged_by_kind() {
    let reference = SessionRef::Alias(SessionAlias::parse("brisk-amber-lantern").unwrap());
    let json = serde_json::to_value(&reference).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "kind": "alias", "value": "brisk-amber-lantern" })
    );
    assert_eq!(
        serde_json::from_value::<SessionRef>(json).unwrap(),
        reference
    );
    let planted = serde_json::json!({ "kind": "alias", "value": "@board.slug" });
    assert!(serde_json::from_value::<SessionRef>(planted).is_err());
}

#[test]
fn refusals_have_the_exec_reason_spellings() {
    let taken = serde_json::to_value(IdentityError::SessionNameTaken).unwrap();
    assert_eq!(taken, "session_name_taken");
    let disabled = serde_json::to_value(IdentityError::RegistryDisabled).unwrap();
    assert_eq!(disabled, "registry_disabled");
    let invalid = serde_json::to_value(IdentityError::Invalid {
        reason: "the session cursor is invalid".to_owned(),
    })
    .unwrap();
    assert_eq!(
        invalid,
        serde_json::json!({ "invalid": { "reason": "the session cursor is invalid" } })
    );
    let exit_reasons = contract_values::list("exec.exit_reasons", "values");
    assert!(exit_reasons.contains(&"session_name_taken".to_owned()));
}

/// Row 5c-1a, rocket-review's point 2: a workspace root that is not an
/// absolute canonical path within the bound never parses, so it can never be
/// stored.
#[test]
fn a_workspace_root_parses_only_absolute_canonical_and_bounded() {
    let longest = format!("/{}", "r".repeat(WORKSPACE_ROOT_MAX_BYTES - 1));
    for good in [
        "/",
        "/home/person/work",
        "/home/person/my work",
        "/a/.b/c..d/e.",
        &longest,
    ] {
        assert!(
            CanonicalWorkspaceRoot::parse(good).is_ok(),
            "OBSERVED {good:?} refused; EXPECTED an absolute canonical root to parse"
        );
    }
    let over = format!("/{}", "r".repeat(WORKSPACE_ROOT_MAX_BYTES));
    for bad in [
        "",
        "work",
        "./work",
        "~/work",
        "/home/./work",
        "/home/../etc",
        "/home/person/..",
        "/home/person/.",
        "//home",
        "/home//person",
        "/home/person/",
        "/home/per\u{0}son",
        &over,
    ] {
        assert!(
            CanonicalWorkspaceRoot::parse(bad).is_err(),
            "OBSERVED {bad:?} parsed as a canonical workspace root; EXPECTED a refusal"
        );
    }
}

/// The shared case file holds this grammar and lanes-core's together
/// (integration's ruling, 22 November 2026).
#[test]
fn a_lanes_workspace_id_follows_the_shared_cases() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/lanes-workspace-id/cases.json");
    let text = std::fs::read_to_string(&path).expect("the shared case file");
    assert!(
        !text.contains('\\'),
        "the shared case file holds a backslash escape; lanes-core reads one plain string a line"
    );
    let cases: serde_json::Value = serde_json::from_str(&text).expect("the case file is JSON");
    let list = |key: &str| -> Vec<String> {
        cases[key]
            .as_array()
            .unwrap_or_else(|| panic!("the case file has no {key} list"))
            .iter()
            .map(|value| value.as_str().expect("a case is a string").to_owned())
            .collect()
    };
    let accept = list("accept");
    let refuse = list("refuse");
    assert!(
        accept
            .iter()
            .any(|case| case.len() == LANES_WORKSPACE_ID_MAX_BYTES)
            && refuse
                .iter()
                .any(|case| case.len() == LANES_WORKSPACE_ID_MAX_BYTES + 1),
        "the case file holds the bound and one byte over it"
    );
    for case in &accept {
        assert!(
            LanesWorkspaceId::parse(case).is_ok(),
            "OBSERVED {case:?} refused; EXPECTED a Lanes workspace id"
        );
    }
    for case in &refuse {
        assert!(
            LanesWorkspaceId::parse(case).is_err(),
            "OBSERVED {case:?} parsed as a Lanes workspace id; EXPECTED a refusal"
        );
    }
}

/// A registration with a bad root or workspace id is refused when it is
/// decoded, so the service never stores it; one without a root carries no
/// member for it, and the older form without the member still decodes.
#[test]
fn a_registration_decodes_only_good_roots_and_workspace_ids() {
    let base = serde_json::json!({
        "native_session_id": NATIVE,
        "harness": "rocket",
        "workspace": "hypervibe",
        "lane": null,
        "parent": null,
        "custom_name": null
    });
    let older: SessionRegistration =
        serde_json::from_value(base.clone()).expect("the older form decodes");
    assert_eq!(older.workspace_root, None);
    let encoded = serde_json::to_value(&older).expect("encodes");
    assert!(
        encoded.get("workspace_root").is_none(),
        "OBSERVED {encoded}; EXPECTED no workspace_root member when there is none"
    );
    let mut good = base.clone();
    good["workspace_root"] = serde_json::json!("/home/person/work");
    let decoded: SessionRegistration = serde_json::from_value(good).expect("a good root decodes");
    assert_eq!(
        decoded
            .workspace_root
            .as_ref()
            .map(CanonicalWorkspaceRoot::as_str),
        Some("/home/person/work")
    );
    let mut null_root = base.clone();
    null_root["workspace_root"] = serde_json::Value::Null;
    assert!(
        serde_json::from_value::<SessionRegistration>(null_root).is_err(),
        "OBSERVED a registration with workspace_root null decoded; EXPECTED a refusal (a new member is absent, never null)"
    );
    for (member, value) in [
        ("workspace_root", "work"),
        ("workspace_root", "/home/../etc"),
        ("workspace", "-board"),
        ("workspace", "board/one"),
    ] {
        let mut bad = base.clone();
        bad[member] = serde_json::json!(value);
        assert!(
            serde_json::from_value::<SessionRegistration>(bad).is_err(),
            "OBSERVED a registration with {member} {value:?} decoded; EXPECTED a refusal"
        );
    }
}

/// The engine's thread report (S2's reader): every member is required, none
/// may be null, no other member is taken (a principal or a scope is never a
/// request member), and the thread id keeps its 128-byte bound.
#[test]
fn a_thread_report_decodes_only_whole_and_bounded() {
    let base = serde_json::json!({
        "native_session_id": NATIVE,
        "thread": "t-1",
        "created_at_unix_ms": 1_700_000_000_000u64
    });
    let report: ThreadReport =
        serde_json::from_value(base.clone()).expect("a whole report decodes");
    assert_eq!(report.thread.as_str(), "t-1");
    assert_eq!(report.created_at_unix_ms, 1_700_000_000_000);
    assert_eq!(
        serde_json::to_value(&report).expect("encodes"),
        base,
        "the report encodes to the same three members"
    );
    for member in ["native_session_id", "thread", "created_at_unix_ms"] {
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove(member);
        assert!(
            serde_json::from_value::<ThreadReport>(missing).is_err(),
            "a report without {member} is refused"
        );
        let mut null = base.clone();
        null[member] = serde_json::Value::Null;
        assert!(
            serde_json::from_value::<ThreadReport>(null).is_err(),
            "a null {member} is refused"
        );
    }
    for extra in ["principal", "scope", "project_id"] {
        let mut widened = base.clone();
        widened[extra] = serde_json::json!("person-1");
        assert!(
            serde_json::from_value::<ThreadReport>(widened).is_err(),
            "a report naming {extra} is refused"
        );
    }
    let mut longest = base.clone();
    longest["thread"] = serde_json::json!("t".repeat(128));
    assert!(serde_json::from_value::<ThreadReport>(longest).is_ok());
    let mut over = base;
    over["thread"] = serde_json::json!("t".repeat(129));
    assert!(
        serde_json::from_value::<ThreadReport>(over).is_err(),
        "a thread id over 128 bytes is refused"
    );
}

/// The turn ordinal (the coordinator's form of record, 23 November 2026):
/// one absent-only number on a `turn_started` observation, refused on any
/// other kind and as `null`; the older form decodes and an observation
/// without one encodes as the older form did.
#[test]
fn a_turn_ordinal_rides_turn_started_only() {
    let base = serde_json::json!({
        "native_session_id": NATIVE,
        "generation": 1,
        "kind": "turn_started",
        "at_unix_ms": 10
    });
    let older: SessionObservation =
        serde_json::from_value(base.clone()).expect("the older form decodes");
    assert_eq!(older.turn, None);
    assert_eq!(
        serde_json::to_value(&older).expect("encodes"),
        base,
        "without an ordinal the observation encodes as the older form"
    );
    let mut started = base.clone();
    started["turn"] = serde_json::json!(12);
    let decoded: SessionObservation =
        serde_json::from_value(started.clone()).expect("an ordinal on turn_started decodes");
    assert_eq!(decoded.turn, Some(12));
    assert_eq!(serde_json::to_value(&decoded).expect("encodes"), started);
    for kind in ["started", "resumed", "turn_completed", "ended"] {
        let mut other = started.clone();
        other["kind"] = serde_json::json!(kind);
        assert!(
            serde_json::from_value::<SessionObservation>(other).is_err(),
            "an ordinal on {kind} is refused"
        );
    }
    let mut null = base.clone();
    null["turn"] = serde_json::Value::Null;
    assert!(
        serde_json::from_value::<SessionObservation>(null).is_err(),
        "a null ordinal is refused"
    );
    let mut text = base;
    text["turn"] = serde_json::json!("turn-12");
    assert!(
        serde_json::from_value::<SessionObservation>(text).is_err(),
        "the ordinal is a number, never the key's text"
    );
}

/// VIBE-3848 member 2: a registry that does not implement the newest-first
/// read refuses it by the method's name, reads nothing, and never answers
/// the ascending list under it; the refusal is a variant of its own (never
/// Invalid, never Unavailable) and round-trips.
#[test]
fn a_registry_without_the_newest_first_read_refuses_it_by_name() {
    use hv_contracts::ports::identity::{
        LIST_OWN_NEWEST_METHOD, ResolvedSession, SessionCursor, SessionIdentity, SessionPage,
        SessionRegistryPort,
    };

    /// A registry that implements every required method by refusing, and
    /// overrides no provided one.
    struct Bare;

    fn bare<T>() -> Result<T, IdentityError> {
        Err(IdentityError::Unavailable {
            reason: "a bare double".to_owned(),
        })
    }

    impl SessionRegistryPort for Bare {
        fn register(&mut self, _: SessionRegistration) -> Result<SessionIdentity, IdentityError> {
            bare()
        }
        fn observe(&mut self, _: SessionObservation) -> Result<(), IdentityError> {
            bare()
        }
        fn resolve(&self, _: &SessionRef) -> Result<ResolvedSession, IdentityError> {
            bare()
        }
        fn list_own(
            &self,
            _: &str,
            _: Option<&SessionCursor>,
            _: u32,
        ) -> Result<SessionPage, IdentityError> {
            bare()
        }
        fn record_thread(&mut self, _: ThreadReport, _: u64) -> Result<(), IdentityError> {
            bare()
        }
    }

    let answer = Bare.list_own_newest("local", None, 1);
    let wanted = IdentityError::unsupported(LIST_OWN_NEWEST_METHOD);
    println!("OBSERVED {answer:?}; EXPECTED Err({wanted:?})");
    assert_eq!(LIST_OWN_NEWEST_METHOD, "list_own_newest");
    assert_eq!(answer, Err(wanted.clone()));
    assert!(matches!(wanted, IdentityError::Unsupported { .. }));
    assert_eq!(
        wanted.to_string(),
        "this registry does not serve list_own_newest; nothing was read"
    );
    let wire = serde_json::to_value(&wanted).expect("it encodes");
    assert_eq!(
        wire,
        serde_json::json!({ "unsupported": { "method": "list_own_newest" } })
    );
    assert_eq!(
        serde_json::from_value::<IdentityError>(wire).expect("it decodes"),
        wanted
    );
}
