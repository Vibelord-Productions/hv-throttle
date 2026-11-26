//! `hv-contracts::identity`: the `PrincipalRef` wire form, its bounds and
//! its strictness (coordinator, 8 November 2026: kinds person, device,
//! machine and lane agent, with id and organization scope).

use hv_contracts::ident::{BoundError, ID_MAX_BYTES};
use hv_contracts::identity::{
    GrantSubject, PrincipalKind, PrincipalRef, SubjectKind, is_lane_agent_id,
};
use hv_contracts::ports::messaging::LaneAddress;
use serde_json::{Value, json};

fn person() -> PrincipalRef {
    PrincipalRef::new(
        PrincipalKind::Person,
        "0193f1c2-7a4e-7d10-9b2c-3f5e6a7b8c9d",
        "0193f1c2-7a4e-7d10-9b2c-000000000001",
    )
    .expect("a bounded reference")
}

#[test]
fn every_kind_round_trips_with_its_wire_spelling() {
    let spellings = ["person", "device", "machine", "lane_agent"];
    assert_eq!(PrincipalKind::ALL.len(), spellings.len());
    for (kind, spelling) in PrincipalKind::ALL.into_iter().zip(spellings) {
        assert_eq!(kind.as_str(), spelling);
        assert_eq!(serde_json::to_value(kind).expect("encode"), json!(spelling));
        let reference = PrincipalRef::new(kind, "lanes/hypervibe/rocket", "org-1").expect("new");
        let encoded = serde_json::to_value(&reference).expect("encode");
        assert_eq!(
            encoded,
            json!({"kind": spelling, "id": "lanes/hypervibe/rocket", "org": "org-1"})
        );
        let back: PrincipalRef = serde_json::from_value(encoded).expect("decode");
        assert_eq!(back, reference);
    }
}

#[test]
fn the_wire_form_has_exactly_three_members() {
    let encoded = serde_json::to_value(person()).expect("encode");
    let Value::Object(members) = encoded else {
        panic!("not an object")
    };
    let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["id", "kind", "org"]);
}

#[test]
fn an_unknown_member_is_refused() {
    let mut encoded = serde_json::to_value(person()).expect("encode");
    encoded["on_behalf_of"] = json!("someone-else");
    let error = serde_json::from_value::<PrincipalRef>(encoded).expect_err("refused");
    assert!(error.to_string().contains("on_behalf_of"), "{error}");
}

#[test]
fn a_missing_member_is_refused() {
    for missing in ["kind", "id", "org"] {
        let mut encoded = serde_json::to_value(person()).expect("encode");
        encoded.as_object_mut().expect("object").remove(missing);
        let error = serde_json::from_value::<PrincipalRef>(encoded).expect_err(missing);
        assert!(error.to_string().contains(missing), "{missing}: {error}");
    }
}

#[test]
fn an_unknown_kind_is_refused() {
    for kind in ["Person", "user", "agent", "lane-agent", "host", ""] {
        let encoded = json!({"kind": kind, "id": "u-1", "org": "org-1"});
        assert!(
            serde_json::from_value::<PrincipalRef>(encoded).is_err(),
            "{kind:?} decoded"
        );
    }
}

#[test]
fn id_and_org_hold_their_bound_and_refuse_one_byte_more() {
    let at_bound = "a".repeat(ID_MAX_BYTES);
    let over = "a".repeat(ID_MAX_BYTES + 1);
    assert!(PrincipalRef::new(PrincipalKind::Machine, &at_bound, &at_bound).is_ok());
    assert_eq!(
        PrincipalRef::new(PrincipalKind::Machine, &over, "org-1"),
        Err(BoundError::TooLong {
            max: ID_MAX_BYTES,
            len: ID_MAX_BYTES + 1
        })
    );
    assert!(PrincipalRef::new(PrincipalKind::Machine, "w-1", &over).is_err());
    let decoded = serde_json::from_value::<PrincipalRef>(
        json!({"kind": "machine", "id": over, "org": "org-1"}),
    );
    assert!(decoded.is_err(), "an over-bound id decoded");
}

#[test]
fn empty_and_out_of_alphabet_values_are_refused() {
    assert_eq!(
        PrincipalRef::new(PrincipalKind::Device, "", "org-1"),
        Err(BoundError::Empty)
    );
    assert_eq!(
        PrincipalRef::new(PrincipalKind::Device, "d-1", ""),
        Err(BoundError::Empty)
    );
    for bad in ["has space", "quote\"", "back\\slash", "tab\t", "caf\u{e9}"] {
        assert!(
            PrincipalRef::new(PrincipalKind::Device, bad, "org-1").is_err(),
            "{bad:?} accepted as an id"
        );
        let decoded = serde_json::from_value::<PrincipalRef>(
            json!({"kind": "device", "id": "d-1", "org": bad}),
        );
        assert!(decoded.is_err(), "{bad:?} decoded as an org");
    }
}

#[test]
fn the_organization_is_part_of_identity() {
    let first = person();
    let other_org =
        PrincipalRef::new(PrincipalKind::Person, first.id.as_str(), "org-2").expect("new");
    assert_ne!(
        first, other_org,
        "one person in two organizations has two references"
    );
    let other_kind =
        PrincipalRef::new(PrincipalKind::Device, first.id.as_str(), first.org.as_str())
            .expect("new");
    assert_ne!(
        first, other_kind,
        "the same id under another kind is another principal"
    );
    assert!(first.is_person());
    assert!(!other_kind.is_person());
}

#[test]
fn display_is_kind_id_and_org() {
    let reference =
        PrincipalRef::new(PrincipalKind::LaneAgent, "@hypervibe.rocket", "org-1").expect("new");
    assert_eq!(reference.to_string(), "lane_agent:@hypervibe.rocket@org-1");
}

mod grant_subject {
    use hv_contracts::ident::BoundError;
    use hv_contracts::identity::{GrantSubject, PrincipalKind, PrincipalRef, SubjectKind};
    use serde_json::json;

    #[test]
    fn every_kind_round_trips_and_only_teams_and_workspaces_are_groups() {
        let spellings = [
            "person",
            "device",
            "machine",
            "lane_agent",
            "team",
            "workspace",
        ];
        assert_eq!(SubjectKind::ALL.len(), spellings.len());
        for (kind, spelling) in SubjectKind::ALL.into_iter().zip(spellings) {
            assert_eq!(kind.as_str(), spelling);
            let subject = GrantSubject::new(kind, "s-1", "org-1").expect("new");
            let encoded = serde_json::to_value(&subject).expect("encode");
            assert_eq!(
                encoded,
                json!({"kind": spelling, "id": "s-1", "org": "org-1"})
            );
            let back: GrantSubject = serde_json::from_value(encoded).expect("decode");
            assert_eq!(back, subject);
            let group = matches!(kind, SubjectKind::Team | SubjectKind::Workspace);
            assert_eq!(subject.is_group(), group, "{spelling}");
            assert_eq!(subject.principal().is_none(), group, "{spelling}");
        }
    }

    #[test]
    fn every_principal_reference_is_a_subject_with_the_same_wire_form() {
        for kind in PrincipalKind::ALL {
            let principal = PrincipalRef::new(kind, "p-1", "org-1").expect("new");
            let subject = GrantSubject::from(principal.clone());
            assert_eq!(
                serde_json::to_value(&subject).expect("encode"),
                serde_json::to_value(&principal).expect("encode"),
                "{kind}"
            );
            let decoded: GrantSubject =
                serde_json::from_value(serde_json::to_value(&principal).expect("encode"))
                    .expect("a principal decodes as a subject");
            assert_eq!(decoded.principal(), Some(principal), "{kind}");
        }
    }

    #[test]
    fn a_group_never_decodes_as_a_principal() {
        for kind in ["team", "workspace"] {
            let encoded = json!({"kind": kind, "id": "t-1", "org": "org-1"});
            assert!(
                serde_json::from_value::<PrincipalRef>(encoded).is_err(),
                "a {kind} decoded as a principal"
            );
        }
    }

    #[test]
    fn unknown_members_kinds_and_bounds_are_refused() {
        let mut encoded = json!({"kind": "team", "id": "t-1", "org": "org-1"});
        encoded["members"] = json!(["u-1"]);
        assert!(
            serde_json::from_value::<GrantSubject>(encoded).is_err(),
            "a member list must never ride in a subject"
        );
        for kind in ["organization", "group", "Team", ""] {
            let encoded = json!({"kind": kind, "id": "t-1", "org": "org-1"});
            assert!(
                serde_json::from_value::<GrantSubject>(encoded).is_err(),
                "{kind:?}"
            );
        }
        assert_eq!(
            GrantSubject::new(SubjectKind::Workspace, "", "org-1"),
            Err(BoundError::Empty)
        );
        let over = "w".repeat(hv_contracts::ident::ID_MAX_BYTES + 1);
        assert!(GrantSubject::new(SubjectKind::Workspace, &over, "org-1").is_err());
    }

    #[test]
    fn display_is_kind_id_and_org() {
        let subject = GrantSubject::new(SubjectKind::Team, "team-7", "org-1").expect("new");
        assert_eq!(subject.to_string(), "team:team-7@org-1");
    }
}

mod team_ref {
    use hv_contracts::ident::{BoundError, ID_MAX_BYTES};
    use hv_contracts::identity::{GrantSubject, NotATeam, SubjectKind, TeamRef};
    use serde_json::json;

    fn team() -> TeamRef {
        TeamRef::new("team-7", "org-1").expect("a team")
    }

    #[test]
    fn the_wire_form_is_the_grant_subjects() {
        let encoded = serde_json::to_value(team()).expect("encode");
        assert_eq!(
            encoded,
            json!({"kind": "team", "id": "team-7", "org": "org-1"})
        );
        assert_eq!(
            encoded,
            serde_json::to_value(team().subject()).expect("encode")
        );
        let back: TeamRef = serde_json::from_value(encoded).expect("decode");
        assert_eq!(back, team());
        assert_eq!(back.id().as_str(), "team-7");
        assert_eq!(back.org().as_str(), "org-1");
    }

    #[test]
    fn a_subject_of_any_other_kind_is_refused() {
        for kind in SubjectKind::ALL {
            let subject = GrantSubject::new(kind, "s-1", "org-1").expect("a subject");
            let encoded = serde_json::to_value(&subject).expect("encode");
            if kind == SubjectKind::Team {
                assert!(TeamRef::try_from(subject).is_ok());
                assert!(serde_json::from_value::<TeamRef>(encoded).is_ok());
            } else {
                assert_eq!(TeamRef::try_from(subject), Err(NotATeam(kind)), "{kind}");
                assert!(
                    serde_json::from_value::<TeamRef>(encoded).is_err(),
                    "a {kind} decoded as a team"
                );
            }
        }
        assert_eq!(
            NotATeam(SubjectKind::Person).to_string(),
            "a team reference names kind team, not person"
        );
    }

    #[test]
    fn the_subjects_bounds_and_strictness_hold() {
        let at_bound = "t".repeat(ID_MAX_BYTES);
        assert!(TeamRef::new(&at_bound, "org-1").is_ok());
        assert!(matches!(
            TeamRef::new(&"t".repeat(ID_MAX_BYTES + 1), "org-1"),
            Err(BoundError::TooLong { .. })
        ));
        assert!(TeamRef::new("team-7", "").is_err());
        let extra = json!({"kind": "team", "id": "team-7", "org": "org-1", "name": "x"});
        assert!(serde_json::from_value::<TeamRef>(extra).is_err());
    }

    #[test]
    fn it_converts_to_its_subject_and_displays_as_one() {
        assert_eq!(GrantSubject::from(team()).kind, SubjectKind::Team);
        assert!(team().subject().is_group());
        assert_eq!(team().to_string(), "team:team-7@org-1");
    }
}

mod membership_role {
    use std::str::FromStr;

    use hv_contracts::identity::{MembershipRole, UnknownRole};

    #[test]
    fn the_closed_order_is_member_admin_owner() {
        let roles = [
            MembershipRole::Member,
            MembershipRole::Admin,
            MembershipRole::Owner,
        ];
        let mut sorted = [
            MembershipRole::Owner,
            MembershipRole::Member,
            MembershipRole::Admin,
        ];
        sorted.sort();
        assert_eq!(sorted, roles);
        for (role, spelling) in roles.into_iter().zip(["member", "admin", "owner"]) {
            assert_eq!(role.to_string(), spelling);
            assert_eq!(MembershipRole::parse(spelling), Ok(role));
            assert_eq!(MembershipRole::from_str(spelling), Ok(role));
        }
    }

    #[test]
    fn an_unknown_spelling_is_a_typed_refusal() {
        for refused in ["", "Member", "ADMIN", "owner ", "superuser", "admins"] {
            assert_eq!(
                MembershipRole::parse(refused),
                Err(UnknownRole(refused.to_owned())),
                "{refused:?} parsed"
            );
        }
        assert_eq!(
            UnknownRole("superuser".to_owned()).to_string(),
            "\"superuser\" is not an organization role: member, admin or owner"
        );
    }
}

/// BW8825-Q1: a lane agent's id has one form, `@` and a W15 lane address
/// (`<board>.<slug>`), so a grant that compares ids by bytes meets one
/// spelling. The checked constructors build it from a parsed address.
#[test]
fn a_lane_agent_is_named_by_at_and_its_lane_address() {
    let address = LaneAddress::parse("hypervibe.rocket").expect("a W15 address");
    let principal = PrincipalRef::lane_agent(&address, "personal").expect("a lane agent");
    assert_eq!(principal.kind, PrincipalKind::LaneAgent);
    assert_eq!(
        principal.id.as_str(),
        "@hypervibe.rocket",
        "EXPECTED the id to be @ and the address"
    );
    let subject = GrantSubject::lane_agent(&address, "personal").expect("a lane agent subject");
    assert_eq!(subject.kind, SubjectKind::LaneAgent);
    assert_eq!(
        subject.id.as_str(),
        "@hypervibe.rocket",
        "EXPECTED the subject id to be @ and the address"
    );
    assert_eq!(subject.principal(), Some(principal));
}

#[test]
fn only_the_at_address_form_is_a_lane_agent_id() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/lane-agent-id/cases.json");
    let text = std::fs::read_to_string(&path).expect("the shared case file");
    let cases: Value = serde_json::from_str(&text).expect("the case file is JSON");
    let list = |key: &str| -> Vec<String> {
        cases[key]
            .as_array()
            .unwrap_or_else(|| panic!("the case file has no {key} list"))
            .iter()
            .map(|value| value.as_str().expect("a case is a string").to_owned())
            .collect()
    };
    let (accept, refuse) = (list("accept"), list("refuse"));
    assert!(
        accept.len() >= 5 && refuse.len() >= 10,
        "the case file lists too few cases"
    );
    for id in &accept {
        assert!(
            is_lane_agent_id(id),
            "EXPECTED {id:?} accepted as a lane agent id"
        );
        let address = LaneAddress::parse(id).expect("an accepted id holds a lane address");
        let built = PrincipalRef::lane_agent(&address, "personal").expect("a lane agent");
        assert_eq!(
            built.id.as_str(),
            id,
            "EXPECTED the checked constructor to spell {id:?} the same way"
        );
    }
    for id in &refuse {
        assert!(
            !is_lane_agent_id(id),
            "EXPECTED {id:?} refused as a lane agent id"
        );
    }
}
