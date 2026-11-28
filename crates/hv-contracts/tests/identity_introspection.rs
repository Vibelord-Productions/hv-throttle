//! `hv-contracts::identity::introspection`, the session-introspection
//! documents `hypervibe.session-introspection/1` (S2, BEY-7637), and the
//! caller's `ports::identity::SessionIntrospectionPort`.
//!
//! The golden documents under `tests/fixtures/identity/introspection/` are
//! hand-written, not generated: the request, four live answers and the
//! seven refusals each round-trip byte for byte, and every document under
//! `refused/` must fail to decode. The bytes the socket wrote before `role`
//! and `session_method` (hypervibe #226) are checked against a copy of that
//! release's own answer type. v1 answers person sessions only; its sabotage
//! legs plant a live answer for a machine actor's session and see it
//! refused. The fourth live answer is a campaign trial's (VIBE-3730), the
//! one machine session answered live, and only with its trial grant.
//!
//! The person id, organization, machine and team ids in the fixtures are
//! illustrative fixture values; the person id is the one hv-service's
//! mapper derives for the issuer `https://accounts.google.com` and the `sub`
//! `110169484474386276334`.

use std::fmt::Debug;
use std::fs;
use std::path::PathBuf;

use hv_contracts::ident::{ID_MAX_BYTES, LIST_MAX};
use hv_contracts::ident::{Id, Name};
use hv_contracts::identity::introspection::*;
use hv_contracts::identity::{
    GrantSubject, MembershipRole, PrincipalKind, PrincipalRef, SubjectKind,
};
use hv_contracts::model::{ModelRef, WireEnum};
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::identity::{IntrospectionError, SessionIntrospectionPort};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const SESSION: &str = "0b2f6c1e-5a4d-4e3b-9c2a-1f0e9d8c7b6a";
/// base64url of SHA-256("hypervibe thumbprint vector"), computed outside Rust.
const THUMBPRINT: &str = "8LkhF6ePNHnMHuRKjtKQsFPExhlNN6x49l7Rie4DcXY";
const THUMBPRINT_HEX: &str = "f0b92117a78f3479cc1ee44a8ed290b053c4c6194d37ac78f65ed189ee037176";
const PERSON: &str = "oidc-1041941f4c11979bb8ad1ec55b855b58176a66831d2ec76d09f08f30601237e8";
const ORG: &str = "6f1c1a4e-2b1d-4c7a-9a5e-0d5b3f1e2a10";
const MACHINE: &str = "0b6a4e0c-8d4f-8a1b-9c2d-3e4f5a6b7c8d";
const TEAM: &str = "a3d2c1b0-9e8f-4a7b-8c6d-5e4f3a2b1c0d";
const EXPIRY: &str = "2026-11-09T12:00:00Z";

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/identity/introspection")
        .join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.strip_suffix('\n').unwrap_or(&text).to_owned()
}

/// Decode fixture `name`, encode it again and require the fixture's bytes.
fn round_trip<T: Serialize + DeserializeOwned + Debug>(name: &str) -> T {
    let json = fixture(name);
    let value: T = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{name}: {e}"));
    let again = serde_json::to_string(&value).expect("encode");
    assert_eq!(again, json, "{name} re-encodes byte for byte");
    value
}

/// Decode `json`, require a refusal and return its text.
fn refused_text<T: DeserializeOwned + Debug>(what: &str, json: &str) -> String {
    match serde_json::from_str::<T>(json) {
        Ok(value) => panic!("{what} decoded: {value:?}"),
        Err(error) => error.to_string(),
    }
}

/// Decode fixture `refused/name`, require a refusal and return its text.
fn refused<T: DeserializeOwned + Debug>(name: &str) -> String {
    refused_text::<T>(name, &fixture(&format!("refused/{name}")))
}

/// Replace exactly one occurrence of `from` in `json`.
fn mutate(json: &str, from: &str, to: &str) -> String {
    assert_eq!(json.matches(from).count(), 1, "{from} occurs once");
    json.replacen(from, to, 1)
}

fn reference(kind: PrincipalKind, id: &str) -> PrincipalRef {
    PrincipalRef::new(kind, id, ORG).expect("a bounded reference")
}

fn team(id: &str) -> GrantSubject {
    GrantSubject::new(SubjectKind::Team, id, ORG).expect("a bounded subject")
}

/// A live session of `method` with `role`, the golden's other values.
fn session(
    role: MembershipRole,
    method: SessionMethod,
) -> Result<LiveSession, IntrospectionInvariant> {
    LiveSession::new(
        reference(PrincipalKind::Person, PERSON),
        reference(PrincipalKind::Machine, MACHINE),
        vec![team(TEAM)],
        EXPIRY,
        role,
        method,
    )
}

fn thumbprint_bytes() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&THUMBPRINT_HEX[2 * i..2 * i + 2], 16).expect("hex");
    }
    bytes
}

fn request() -> IntrospectionRequest {
    IntrospectionRequest {
        session: SessionToken::parse(SESSION).expect("a session id"),
        key_thumbprint: KeyThumbprint::parse(THUMBPRINT).expect("a thumbprint"),
    }
}

const REFUSALS: [(IntrospectionRefusal, &str); 7] = [
    (IntrospectionRefusal::PeerRefused, "peer_refused"),
    (IntrospectionRefusal::Busy, "busy"),
    (IntrospectionRefusal::TooLarge, "too_large"),
    (IntrospectionRefusal::Malformed, "malformed"),
    (IntrospectionRefusal::NotLive, "not_live"),
    (IntrospectionRefusal::ScopedSession, "scoped_session"),
    (IntrospectionRefusal::Unavailable, "unavailable"),
];

#[test]
fn the_golden_request_round_trips_byte_for_byte() {
    let decoded: IntrospectionRequest = round_trip("request.json");
    assert_eq!(decoded, request());
    assert_eq!(decoded.session.as_str(), SESSION);
    assert_eq!(decoded.key_thumbprint.as_bytes(), &thumbprint_bytes());
    let mut line = fixture("request.json").into_bytes();
    line.push(b'\n');
    assert_eq!(request().to_line(), line);
    assert!(line.len() < MAX_REQUEST_BYTES);
}

#[test]
fn the_golden_live_answers_round_trip_byte_for_byte() {
    let answer: IntrospectionAnswer = round_trip("answer.live.json");
    assert_eq!(answer.outcome(), IntrospectionOutcome::Live);
    assert_eq!(answer.refusal(), None);
    let live = answer.live().expect("live");
    assert_eq!(live.principal(), &reference(PrincipalKind::Person, PERSON));
    assert_eq!(live.machine(), &reference(PrincipalKind::Machine, MACHINE));
    assert_eq!(
        live.grant_subject(),
        GrantSubject::from(reference(PrincipalKind::Person, PERSON))
    );
    assert_eq!(live.teams(), &[team(TEAM)]);
    assert_eq!(live.expires_at(), EXPIRY);
    assert_eq!(live.role(), MembershipRole::Member);
    assert_eq!(live.session_method(), SessionMethod::BrowserPkce);
    let built = IntrospectionAnswer::Live(
        session(MembershipRole::Member, SessionMethod::BrowserPkce).expect("live"),
    );
    assert_eq!(answer, built);
    let mut line = fixture("answer.live.json").into_bytes();
    line.push(b'\n');
    assert_eq!(built.to_line(), line);
    assert!(line.len() < MAX_ANSWER_BYTES);

    let device: IntrospectionAnswer = round_trip("answer.live.device_code.json");
    let live = device.live().expect("live");
    assert_eq!(live.session_method(), SessionMethod::DeviceCode);
    assert_eq!(live.role(), MembershipRole::Member);
    assert_eq!(live.teams().len(), 2);
    assert_eq!(live.expires_at(), "2026-11-09T12:00:00.250Z");

    let owner: IntrospectionAnswer = round_trip("answer.live.owner_no_teams.json");
    let live = owner.live().expect("live");
    assert_eq!(live.session_method(), SessionMethod::WebPkce);
    assert_eq!(live.role(), MembershipRole::Owner);
    assert!(live.teams().is_empty());
}

#[test]
fn the_seven_golden_refusals_round_trip_byte_for_byte() {
    for (reason, spelling) in REFUSALS {
        let name = format!("answer.refused.{spelling}.json");
        let answer: IntrospectionAnswer = round_trip(&name);
        assert_eq!(answer, IntrospectionAnswer::Refused(reason));
        assert_eq!(answer.outcome(), IntrospectionOutcome::Refused);
        assert_eq!(answer.refusal(), Some(reason));
        assert!(answer.live().is_none());
        let mut line = fixture(&name).into_bytes();
        line.push(b'\n');
        assert_eq!(IntrospectionAnswer::Refused(reason).to_line(), line);
    }
}

/// hv-service's `introspection::Reason` as hypervibe #226 merged it
/// (`apps/hv-service/src/introspection.rs` at `3ba1a7f2`), attributes and
/// order kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MergedReason {
    PeerRefused,
    Busy,
    TooLarge,
    Malformed,
    NotLive,
    ScopedSession,
    Unavailable,
}

/// hv-service's `introspection::Outcome` as #226 merged it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MergedOutcome {
    Live,
    Refused,
}

/// hv-service's `introspection::Answer` as #226 merged it, attributes and
/// member order kept: the socket's wire before `role` and `session_method`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MergedAnswer {
    schema: String,
    outcome: MergedOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<MergedReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    principal: Option<PrincipalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine: Option<PrincipalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant_subject: Option<GrantSubject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    teams: Option<Vec<GrantSubject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}

impl MergedAnswer {
    fn refused(reason: MergedReason) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            outcome: MergedOutcome::Refused,
            reason: Some(reason),
            principal: None,
            machine: None,
            grant_subject: None,
            teams: None,
            expires_at: None,
        }
    }

    fn live() -> Self {
        let person = reference(PrincipalKind::Person, PERSON);
        Self {
            schema: SCHEMA.to_owned(),
            outcome: MergedOutcome::Live,
            reason: None,
            grant_subject: Some(GrantSubject::from(person.clone())),
            principal: Some(person),
            machine: Some(reference(PrincipalKind::Machine, MACHINE)),
            teams: Some(vec![team(TEAM)]),
            expires_at: Some(EXPIRY.to_owned()),
        }
    }
}

/// The request example of #226's module doc, verbatim but for the values.
const MERGED_REQUEST: &str = r#"{"schema":"hypervibe.session-introspection/1","session":"0b2f6c1e-5a4d-4e3b-9c2a-1f0e9d8c7b6a","key_thumbprint":"8LkhF6ePNHnMHuRKjtKQsFPExhlNN6x49l7Rie4DcXY"}"#;

#[test]
fn the_bytes_the_socket_wrote_before_role_and_session_method_are_unchanged() {
    // The request: #226's documented line is the golden, byte for byte.
    assert_eq!(fixture("request.json"), MERGED_REQUEST);
    let request: IntrospectionRequest =
        serde_json::from_str(MERGED_REQUEST).expect("the merged request decodes");
    assert_eq!(
        serde_json::to_string(&request).expect("encode"),
        MERGED_REQUEST
    );
    // A request is accepted whatever the member order, as before.
    let reordered =
        format!(r#"{{"key_thumbprint":"{THUMBPRINT}","schema":"{SCHEMA}","session":"{SESSION}"}}"#);
    let decoded: IntrospectionRequest = serde_json::from_str(&reordered).expect("decode");
    assert_eq!(decoded, request);

    // Every refusal is byte-identical, and the merged type reads it back.
    for ((reason, _), merged) in REFUSALS.into_iter().zip([
        MergedReason::PeerRefused,
        MergedReason::Busy,
        MergedReason::TooLarge,
        MergedReason::Malformed,
        MergedReason::NotLive,
        MergedReason::ScopedSession,
        MergedReason::Unavailable,
    ]) {
        let before = serde_json::to_string(&MergedAnswer::refused(merged)).expect("encode");
        let now = serde_json::to_string(&IntrospectionAnswer::Refused(reason)).expect("encode");
        assert_eq!(now, before, "{reason} refusal");
        let back: MergedAnswer = serde_json::from_str(&now).expect("the merged type reads it");
        assert_eq!(back, MergedAnswer::refused(merged));
    }

    // A live answer keeps every member #226 wrote, in its order and bytes,
    // and adds `role` and `session_method` after them.
    let before = serde_json::to_string(&MergedAnswer::live()).expect("encode");
    let now = serde_json::to_string(&IntrospectionAnswer::Live(
        session(MembershipRole::Member, SessionMethod::BrowserPkce).expect("live"),
    ))
    .expect("encode");
    let prefix = before.strip_suffix('}').expect("an object");
    assert_eq!(
        now,
        format!(r#"{prefix},"role":"member","session_method":"browser_pkce"}}"#)
    );
    assert_eq!(now, fixture("answer.live.json"));

    // #226's live line, without the two members, is what the refused
    // fixture holds: a caller now requires both.
    assert_eq!(fixture("refused/answer.without_role.json"), before);
    let error = refused::<IntrospectionAnswer>("answer.without_role.json");
    assert!(error.contains("every identity member"), "{error}");
}

#[test]
fn the_wire_enums_keep_their_spellings() {
    fn table<E: WireEnum + Debug + Serialize + DeserializeOwned>(spellings: &[&str]) {
        assert_eq!(E::ALL.len(), spellings.len());
        for (variant, spelling) in E::ALL.iter().zip(spellings) {
            assert_eq!(variant.wire(), *spelling);
            let encoded = serde_json::to_string(variant).expect("encode");
            assert_eq!(encoded, format!("\"{spelling}\""));
            let back: E = serde_json::from_str(&encoded).expect("decode");
            assert_eq!(back, *variant);
        }
        let error = refused_text::<E>("an unknown spelling", "\"unknown\"");
        assert!(error.contains("unknown variant"), "{error}");
    }
    table::<SessionMethod>(&[
        "browser_pkce",
        "device_code",
        "web_pkce",
        "machine_standing",
        "device_token",
        "campaign_trial",
    ]);
    table::<MembershipRole>(&["member", "admin", "owner"]);
    table::<IntrospectionOutcome>(&["live", "refused"]);
    let spellings: Vec<&str> = REFUSALS.iter().map(|(_, spelling)| *spelling).collect();
    table::<IntrospectionRefusal>(&spellings);
    // Exact, lowercase spellings only.
    refused_text::<MembershipRole>("a capitalized role", "\"Member\"");
    refused_text::<SessionMethod>("another vocabulary's word", "\"oidc_web\"");
}

#[test]
fn session_methods_split_into_person_and_machine_actors() {
    let actors = [
        (SessionMethod::BrowserPkce, PrincipalKind::Person),
        (SessionMethod::DeviceCode, PrincipalKind::Person),
        (SessionMethod::WebPkce, PrincipalKind::Person),
        (SessionMethod::MachineStanding, PrincipalKind::Machine),
        (SessionMethod::DeviceToken, PrincipalKind::Machine),
        (SessionMethod::CampaignTrial, PrincipalKind::Machine),
    ];
    assert_eq!(actors.len(), SessionMethod::ALL.len());
    for (method, actor) in actors {
        assert_eq!(method.actor_kind(), actor, "{method}");
    }
}

#[test]
fn membership_roles_are_ordered_lowest_authority_first() {
    assert!(MembershipRole::Member < MembershipRole::Admin);
    assert!(MembershipRole::Admin < MembershipRole::Owner);
}

#[test]
fn v1_answers_person_sessions_only() {
    for method in SessionMethod::ALL.iter().copied() {
        for role in MembershipRole::ALL.iter().copied() {
            let built = session(role, method);
            match method.actor_kind() {
                PrincipalKind::Machine => assert_eq!(
                    built,
                    Err(IntrospectionInvariant::MachineSession(method)),
                    "{method} as {role}"
                ),
                _ if method == SessionMethod::DeviceCode && role != MembershipRole::Member => {
                    assert_eq!(built, Err(IntrospectionInvariant::DeviceCodeRole(role)));
                }
                _ => assert!(built.is_ok(), "{method} as {role}"),
            }
        }
    }
    for name in [
        "answer.machine_standing.json",
        "answer.device_token.json",
        "answer.machine_principal.json",
    ] {
        let error = refused::<IntrospectionAnswer>(name);
        assert!(
            error.contains("v1 answers person sessions only"),
            "{name}: {error}"
        );
    }
    let error = refused::<IntrospectionAnswer>("answer.principal_not_person.json");
    assert!(error.contains("not a person"), "{error}");
}

/// Sabotage: plant a live answer for a machine actor's session, as a server
/// that skipped the person-only rule would write it. The unplanted golden
/// decodes; each planted word alone makes it refused.
#[test]
fn sabotage_a_live_answer_for_a_machine_actor_is_refused() {
    let golden = fixture("answer.live.json");
    serde_json::from_str::<IntrospectionAnswer>(&golden).expect("the golden decodes");
    for machine_method in ["machine_standing", "device_token"] {
        let planted = mutate(
            &golden,
            r#""session_method":"browser_pkce""#,
            &format!(r#""session_method":"{machine_method}""#),
        );
        let error = refused_text::<IntrospectionAnswer>(machine_method, &planted);
        assert!(
            error.contains("v1 answers person sessions only"),
            "{machine_method}: {error}"
        );
    }
    // The principal flipped to a machine, the method left a person's.
    let planted = golden.replace(
        &format!(r#"{{"kind":"person","id":"{PERSON}""#),
        &format!(r#"{{"kind":"machine","id":"{PERSON}""#),
    );
    assert_ne!(planted, golden);
    let error = refused_text::<IntrospectionAnswer>("a machine principal", &planted);
    assert!(error.contains("not a person"), "{error}");
}

#[test]
fn a_device_code_session_carries_exactly_member() {
    assert!(session(MembershipRole::Member, SessionMethod::DeviceCode).is_ok());
    for (name, role) in [
        ("answer.device_code_admin.json", MembershipRole::Admin),
        ("answer.device_code_owner.json", MembershipRole::Owner),
    ] {
        assert_eq!(
            session(role, SessionMethod::DeviceCode),
            Err(IntrospectionInvariant::DeviceCodeRole(role))
        );
        let error = refused::<IntrospectionAnswer>(name);
        assert!(
            error.contains("device_code session carries the role member"),
            "{name}: {error}"
        );
    }
    // Any role on a person's other methods.
    for method in [SessionMethod::BrowserPkce, SessionMethod::WebPkce] {
        for role in MembershipRole::ALL.iter().copied() {
            assert!(session(role, method).is_ok(), "{method} as {role}");
        }
    }
}

#[test]
fn an_answer_is_all_or_nothing() {
    for (name, rule) in [
        (
            "answer.live_with_reason.json",
            "every identity member and no reason",
        ),
        (
            "answer.without_role.json",
            "every identity member and no reason",
        ),
        (
            "answer.without_session_method.json",
            "every identity member and no reason",
        ),
        (
            "answer.refused_without_reason.json",
            "its reason and no identity member",
        ),
        (
            "answer.refused_with_principal.json",
            "its reason and no identity member",
        ),
    ] {
        let error = refused::<IntrospectionAnswer>(name);
        assert!(error.contains(rule), "{name}: {error}");
    }
}

#[test]
fn the_references_of_a_live_answer_agree() {
    for (name, rule) in [
        ("answer.machine_not_machine.json", "not a machine"),
        (
            "answer.grant_subject_not_principal.json",
            "grant subject is not the principal",
        ),
        ("answer.other_organization.json", "another organization"),
        (
            "answer.team_other_organization.json",
            "another organization",
        ),
        ("answer.team_not_team.json", "not a team subject"),
        ("answer.expiry_not_utc.json", "RFC 3339 UTC"),
    ] {
        let error = refused::<IntrospectionAnswer>(name);
        assert!(error.contains(rule), "{name}: {error}");
    }
}

#[test]
fn unknown_members_words_and_schemas_are_refused() {
    for (name, rule) in [
        ("answer.unknown_member.json", "unknown field"),
        ("answer.other_schema.json", "the schema is not"),
        ("answer.unknown_role.json", "unknown variant"),
        ("answer.unknown_method.json", "unknown variant"),
        ("answer.unknown_reason.json", "unknown variant"),
        ("answer.unknown_outcome.json", "unknown variant"),
    ] {
        let error = refused::<IntrospectionAnswer>(name);
        assert!(error.contains(rule), "{name}: {error}");
    }
    for (name, rule) in [
        ("request.other_schema.json", "the schema is not"),
        ("request.unknown_member.json", "unknown field"),
        ("request.missing_thumbprint.json", "missing field"),
        ("request.session_not_uuid.json", "canonical session id"),
        ("request.thumbprint_padded.json", "base64url"),
        ("request.thumbprint_spare_bits.json", "base64url"),
    ] {
        let error = refused::<IntrospectionRequest>(name);
        assert!(error.contains(rule), "{name}: {error}");
        assert!(
            !error.contains(SESSION),
            "{name}: the bearer is never echoed"
        );
    }
}

#[test]
fn the_expiry_is_an_rfc_3339_utc_timestamp() {
    for good in [
        EXPIRY,
        "2026-11-09T12:00:00.250Z",
        "2026-12-31T23:59:60Z",
        "2026-11-09T12:00:00.123456789Z",
    ] {
        assert!(is_utc_timestamp(good), "{good}");
    }
    assert_eq!("2026-11-09T12:00:00.123456789Z".len(), EXPIRY_MAX_BYTES);
    for bad in [
        "",
        "soon later",
        "2026-11-09T13:00:00+01:00",
        "2026-11-09 12:00:00Z",
        "2026-11-09t12:00:00z",
        "2026-11-09T12:00:00",
        "2026-13-09T12:00:00Z",
        "2026-11-00T12:00:00Z",
        "2026-11-32T12:00:00Z",
        "2026-11-09T24:00:00Z",
        "2026-11-09T12:60:00Z",
        "2026-11-09T12:00:61Z",
        "2026-11-09T12:00:00.Z",
        "2026-11-09T12:00:00.1234567890Z",
        "+026-11-09T12:00:00Z",
        "2026-11-09T12:00:00Z ",
    ] {
        assert!(!is_utc_timestamp(bad), "{bad:?}");
    }
}

#[test]
fn teams_hold_their_bound_and_refuse_one_more() {
    let teams =
        |n: usize| -> Vec<GrantSubject> { (0..n).map(|i| team(&format!("team-{i}"))).collect() };
    let at_bound = LiveSession::new(
        reference(PrincipalKind::Person, PERSON),
        reference(PrincipalKind::Machine, MACHINE),
        teams(LIST_MAX),
        EXPIRY,
        MembershipRole::Member,
        SessionMethod::BrowserPkce,
    )
    .expect("at the bound");
    let line = IntrospectionAnswer::Live(at_bound).to_line();
    let back: IntrospectionAnswer =
        serde_json::from_slice(&line[..line.len() - 1]).expect("decode at the bound");
    assert_eq!(back.live().expect("live").teams().len(), LIST_MAX);
    assert_eq!(
        LiveSession::new(
            reference(PrincipalKind::Person, PERSON),
            reference(PrincipalKind::Machine, MACHINE),
            teams(LIST_MAX + 1),
            EXPIRY,
            MembershipRole::Member,
            SessionMethod::BrowserPkce,
        ),
        Err(IntrospectionInvariant::TooManyTeams)
    );
    // One team more on the wire is refused at the item past the bound.
    let one_team = serde_json::to_string(&team(TEAM)).expect("encode");
    let many = [one_team.as_str(); LIST_MAX + 1].join(",");
    let planted = mutate(
        &fixture("answer.live.json"),
        &format!("[{one_team}]"),
        &format!("[{many}]"),
    );
    let error = refused_text::<IntrospectionAnswer>("65 teams", &planted);
    assert!(error.contains("bound"), "{error}");
}

#[test]
fn the_largest_legal_answer_fits_its_bound() {
    let id = |c: char| c.to_string().repeat(ID_MAX_BYTES);
    let org = id('o');
    let principal = PrincipalRef::new(PrincipalKind::Person, &id('p'), &org).expect("person");
    let machine = PrincipalRef::new(PrincipalKind::Machine, &id('m'), &org).expect("machine");
    let teams: Vec<GrantSubject> = (0..LIST_MAX)
        .map(|i| {
            let team_id = format!("{i:0>width$}", width = ID_MAX_BYTES);
            GrantSubject::new(SubjectKind::Team, &team_id, &org).expect("team")
        })
        .collect();
    let largest = LiveSession::new(
        principal,
        machine,
        teams,
        "2026-11-09T12:00:00.123456789Z",
        MembershipRole::Member,
        SessionMethod::BrowserPkce,
    )
    .expect("the largest legal answer");
    let line = IntrospectionAnswer::Live(largest).to_line();
    assert!(
        line.len() * 2 < MAX_ANSWER_BYTES,
        "{} bytes is not under half of {MAX_ANSWER_BYTES}",
        line.len()
    );
    // A request has one size: the schema, a session id and a thumbprint.
    assert!(request().to_line().len() * 16 < MAX_REQUEST_BYTES);
}

#[test]
fn a_thumbprint_has_exactly_one_spelling() {
    let parsed = KeyThumbprint::parse(THUMBPRINT).expect("the vector");
    assert_eq!(parsed.as_bytes(), &thumbprint_bytes());
    assert_eq!(parsed.to_base64url(), THUMBPRINT);
    assert_eq!(KeyThumbprint::from_bytes(thumbprint_bytes()), parsed);
    assert_eq!(
        format!("{parsed:?}"),
        format!("KeyThumbprint({THUMBPRINT})")
    );
    assert_eq!(
        KeyThumbprint::parse(&"A".repeat(43)).map(|t| *t.as_bytes()),
        Ok([0u8; 32])
    );
    for value in 0..=u8::MAX {
        let bytes = [value; 32];
        let text = KeyThumbprint::from_bytes(bytes).to_base64url();
        assert_eq!(text.len(), KEY_THUMBPRINT_CHARS);
        assert_eq!(
            KeyThumbprint::parse(&text).map(|t| *t.as_bytes()),
            Ok(bytes)
        );
    }
    for bad in [
        // The two spare bits of the last character must be zero.
        format!("{}B", "A".repeat(42)),
        "A".repeat(42),
        "A".repeat(44),
        format!("{}=", &THUMBPRINT[..42]),
        // The standard alphabet's two characters are not base64url's.
        format!("+{}", &THUMBPRINT[1..]),
        format!("/{}", &THUMBPRINT[1..]),
    ] {
        assert_eq!(
            KeyThumbprint::parse(&bad),
            Err(IntrospectionInvariant::KeyThumbprint),
            "{bad}"
        );
    }
}

#[test]
fn a_session_token_is_a_canonical_uuid_and_never_printed() {
    assert_eq!(
        SessionToken::parse(SESSION).expect("canonical").as_str(),
        SESSION
    );
    // Either case, as the socket accepted from its first release.
    assert!(SessionToken::parse(&SESSION.to_uppercase()).is_ok());
    for bad in [
        SESSION.replace('-', ""),
        format!("{}g", &SESSION[..35]),
        SESSION[..35].to_owned(),
        format!("{SESSION}0"),
        format!("{{{SESSION}}}"),
        String::new(),
    ] {
        assert_eq!(
            SessionToken::parse(&bad),
            Err(IntrospectionInvariant::SessionToken),
            "{bad}"
        );
    }
    let token = SessionToken::parse(SESSION).expect("canonical");
    assert_eq!(format!("{token:?}"), "SessionToken(<redacted>)");
    let shown = format!("{:?}", request());
    assert!(!shown.contains(SESSION), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}

/// Every document under the fixture directory is checked: each golden
/// round-trips, each document under `refused/` fails to decode as its kind,
/// so no fixture sits unread.
#[test]
fn every_fixture_is_a_golden_or_a_refusal() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/identity/introspection");
    let names = |sub: &PathBuf| -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(sub)
            .expect("the fixture directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.ends_with(".json"))
            .collect();
        names.sort();
        names
    };
    let goldens = names(&dir);
    assert_eq!(goldens.len(), 12, "{goldens:?}");
    for name in &goldens {
        if name.starts_with("request.") {
            round_trip::<IntrospectionRequest>(name);
        } else {
            assert!(name.starts_with("answer."), "{name}");
            round_trip::<IntrospectionAnswer>(name);
        }
    }
    let refusals = names(&dir.join("refused"));
    assert!(refusals.len() >= 29, "{refusals:?}");
    for name in &refusals {
        if name.starts_with("request.") {
            refused::<IntrospectionRequest>(name);
        } else {
            assert!(name.starts_with("answer."), "{name}");
            refused::<IntrospectionAnswer>(name);
        }
    }
}

/// A caller's port over an in-memory answerer: live for the golden request,
/// `not_live` otherwise.
struct InMemory;

impl SessionIntrospectionPort for InMemory {
    fn introspect(
        &self,
        asked: &IntrospectionRequest,
    ) -> Result<IntrospectionAnswer, IntrospectionError> {
        if *asked == request() {
            Ok(IntrospectionAnswer::Live(
                session(MembershipRole::Member, SessionMethod::BrowserPkce)
                    .map_err(|_| IntrospectionError::InvalidAnswer)?,
            ))
        } else {
            Ok(IntrospectionAnswer::Refused(IntrospectionRefusal::NotLive))
        }
    }
}

/// A caller's port whose answerer is not there.
struct Absent;

impl SessionIntrospectionPort for Absent {
    fn introspect(
        &self,
        _request: &IntrospectionRequest,
    ) -> Result<IntrospectionAnswer, IntrospectionError> {
        Err(IntrospectionError::Unreachable)
    }
}

/// A caller's port over bytes, as a socket caller decodes one answer line:
/// bounded, then decoded, every failure `InvalidAnswer`.
struct Wire(Vec<u8>);

impl SessionIntrospectionPort for Wire {
    fn introspect(
        &self,
        _request: &IntrospectionRequest,
    ) -> Result<IntrospectionAnswer, IntrospectionError> {
        if self.0.len() > MAX_ANSWER_BYTES {
            return Err(IntrospectionError::InvalidAnswer);
        }
        let line = self
            .0
            .strip_suffix(b"\n")
            .ok_or(IntrospectionError::InvalidAnswer)?;
        serde_json::from_slice(line).map_err(|_| IntrospectionError::InvalidAnswer)
    }
}

#[test]
fn the_port_carries_one_request_to_one_answer() {
    let ports: [&dyn SessionIntrospectionPort; 2] = [&InMemory, &Absent];
    let live = ports[0].introspect(&request()).expect("answered");
    assert_eq!(live.outcome(), IntrospectionOutcome::Live);
    let other = IntrospectionRequest {
        session: SessionToken::parse("1c3a7d2f-6b5e-4f4c-8d3b-2a1f0e9d8c7b").expect("id"),
        key_thumbprint: KeyThumbprint::parse(THUMBPRINT).expect("thumbprint"),
    };
    assert_eq!(
        ports[0].introspect(&other),
        Ok(IntrospectionAnswer::Refused(IntrospectionRefusal::NotLive))
    );
    assert_eq!(
        ports[1].introspect(&request()),
        Err(IntrospectionError::Unreachable)
    );
    assert_eq!(
        IntrospectionError::Unreachable.to_string(),
        "the session introspection did not answer"
    );

    // Over bytes: the golden decodes; a machine actor's live answer, a
    // truncated line and an over-bound line are no answer at all.
    let mut golden = fixture("answer.live.json").into_bytes();
    golden.push(b'\n');
    assert_eq!(Wire(golden).introspect(&request()), Ok(live));
    let mut planted = fixture("refused/answer.machine_standing.json").into_bytes();
    planted.push(b'\n');
    assert_eq!(
        Wire(planted).introspect(&request()),
        Err(IntrospectionError::InvalidAnswer)
    );
    assert_eq!(
        Wire(fixture("answer.refused.not_live.json").into_bytes()).introspect(&request()),
        Err(IntrospectionError::InvalidAnswer),
        "no newline"
    );
    assert_eq!(
        Wire(vec![b' '; MAX_ANSWER_BYTES + 1]).introspect(&request()),
        Err(IntrospectionError::InvalidAnswer)
    );
}

const CAMPAIGN: &str = "c0a1b2c3-d4e5-4f60-8a1b-2c3d4e5f6a7b";
const TRIAL_MACHINE: &str = "d1e2f3a4-b5c6-4d7e-9f80-a1b2c3d4e5f6";
const EXECUTION: &str = "e7c1d2a3-4b5c-4d6e-8f90-a1b2c3d4e5f6";
const TRIAL_EXPIRY: &str = "2026-11-23T22:15:00Z";
const TRIAL_GOLDEN: &str = "answer.live.campaign_trial.json";

fn grant(ceiling: u64) -> TrialGrant {
    TrialGrant {
        execution: Id::new(EXECUTION).expect("an execution id"),
        model: ModelRef {
            pool: Name::new("lab").expect("a pool"),
            model: Name::new("pilot").expect("a model"),
            effort: None,
        },
        ceiling_micros: MicroDollars(ceiling),
    }
}

fn trial_session(
    principal: PrincipalKind,
    ceiling: u64,
) -> Result<LiveSession, IntrospectionInvariant> {
    LiveSession::campaign_trial(
        reference(principal, CAMPAIGN),
        reference(PrincipalKind::Machine, TRIAL_MACHINE),
        vec![],
        TRIAL_EXPIRY,
        grant(ceiling),
    )
}

/// The campaign trial's golden: a dedicated machine principal, `member`,
/// `campaign_trial` and its grant, the same bytes built and decoded.
#[test]
fn the_campaign_trial_golden_carries_its_grant_byte_for_byte() {
    let answer: IntrospectionAnswer = round_trip(TRIAL_GOLDEN);
    let live = answer.live().expect("live");
    assert_eq!(live.principal().kind, PrincipalKind::Machine);
    assert_eq!(live.role(), MembershipRole::Member);
    assert_eq!(live.session_method(), SessionMethod::CampaignTrial);
    assert_eq!(live.expires_at(), TRIAL_EXPIRY);
    assert_eq!(live.trial(), Some(&grant(5_000_000)));
    let built = trial_session(PrincipalKind::Machine, 5_000_000).expect("a campaign trial");
    assert_eq!(built, *live);
    let line = IntrospectionAnswer::Live(built).to_line();
    let mut golden = fixture(TRIAL_GOLDEN).into_bytes();
    golden.push(b'\n');
    assert_eq!(line, golden);
    // A person's session never carries a grant.
    let person = round_trip::<IntrospectionAnswer>("answer.live.json");
    assert_eq!(person.live().expect("live").trial(), None);
}

/// Only a `campaign_trial` session carries a grant, and it always does.
#[test]
fn only_a_campaign_trial_session_carries_a_trial_grant() {
    let golden = fixture(TRIAL_GOLDEN);
    let trial_member =
        &golden[golden.find(r#","trial":"#).expect("the trial member")..golden.len() - 1];
    let without = golden.replace(trial_member, "");
    assert_ne!(without, golden);
    let error = refused_text::<IntrospectionAnswer>("campaign_trial without its grant", &without);
    assert!(
        error.contains("only a campaign_trial session carries a trial grant"),
        "{error}"
    );
    let person = fixture("answer.live.json");
    let with = format!("{}{}}}", &person[..person.len() - 1], trial_member);
    let error = refused_text::<IntrospectionAnswer>("a person's session with a grant", &with);
    assert!(
        error.contains("only a campaign_trial session carries a trial grant"),
        "{error}"
    );
    for method in ["machine_standing", "device_token"] {
        let planted = mutate(
            &golden,
            r#""session_method":"campaign_trial""#,
            &format!(r#""session_method":"{method}""#),
        );
        refused_text::<IntrospectionAnswer>(method, &planted);
    }
    let refused = fixture("answer.refused.not_live.json");
    let with = format!("{}{}}}", &refused[..refused.len() - 1], trial_member);
    let error = refused_text::<IntrospectionAnswer>("a refusal with a grant", &with);
    assert!(error.contains("no identity member"), "{error}");
}

/// The campaign principal is a machine principal, never a person (K7).
#[test]
fn a_campaign_trial_principal_is_never_a_person() {
    for kind in [
        PrincipalKind::Person,
        PrincipalKind::Device,
        PrincipalKind::LaneAgent,
    ] {
        assert_eq!(
            trial_session(kind, 5_000_000),
            Err(IntrospectionInvariant::TrialPrincipal),
            "{kind:?}"
        );
    }
    let golden = fixture(TRIAL_GOLDEN);
    let planted = golden.replace(
        &format!(r#"{{"kind":"machine","id":"{CAMPAIGN}""#),
        &format!(r#"{{"kind":"person","id":"{CAMPAIGN}""#),
    );
    assert_ne!(planted, golden);
    let error = refused_text::<IntrospectionAnswer>("a person as the campaign principal", &planted);
    assert!(error.contains("never a person"), "{error}");
    // LiveSession::new never builds one.
    assert_eq!(
        session(MembershipRole::Member, SessionMethod::CampaignTrial),
        Err(IntrospectionInvariant::MachineSession(
            SessionMethod::CampaignTrial
        ))
    );
}

/// A campaign trial's role is exactly `member`.
#[test]
fn a_campaign_trial_carries_exactly_member() {
    let golden = fixture(TRIAL_GOLDEN);
    for role in ["admin", "owner"] {
        let planted = mutate(
            &golden,
            r#""role":"member""#,
            &format!(r#""role":"{role}""#),
        );
        let error = refused_text::<IntrospectionAnswer>(role, &planted);
        assert!(error.contains("carries the role member"), "{role}: {error}");
    }
}

/// The ceiling is at least one micro-dollar and fits a signed 64-bit column.
#[test]
fn a_campaign_trial_ceiling_is_at_least_one_micro_and_fits_a_signed_column() {
    assert_eq!(TRIAL_CEILING_MAX_MICROS, i64::MAX as u64);
    for ceiling in [0, TRIAL_CEILING_MAX_MICROS + 1, u64::MAX] {
        assert_eq!(
            trial_session(PrincipalKind::Machine, ceiling),
            Err(IntrospectionInvariant::TrialCeiling),
            "{ceiling}"
        );
    }
    for ceiling in [1, TRIAL_CEILING_MAX_MICROS] {
        assert!(
            trial_session(PrincipalKind::Machine, ceiling).is_ok(),
            "{ceiling}"
        );
    }
    let golden = fixture(TRIAL_GOLDEN);
    let planted = mutate(
        &golden,
        r#""ceiling_micros":5000000"#,
        r#""ceiling_micros":0"#,
    );
    let error = refused_text::<IntrospectionAnswer>("a zero ceiling", &planted);
    assert!(error.contains("at least one micro-dollar"), "{error}");
}

/// The grant is closed: an unknown member or a missing one is refused.
#[test]
fn a_trial_grant_is_closed() {
    let golden = fixture(TRIAL_GOLDEN);
    let planted = mutate(
        &golden,
        r#""ceiling_micros":5000000"#,
        r#""ceiling_micros":5000000,"reset":"daily""#,
    );
    refused_text::<IntrospectionAnswer>("an unknown grant member", &planted);
    let planted = mutate(&golden, r#","ceiling_micros":5000000"#, "");
    refused_text::<IntrospectionAnswer>("a grant without its ceiling", &planted);
    let planted = mutate(
        &golden,
        r#""execution":"e7c1d2a3-4b5c-4d6e-8f90-a1b2c3d4e5f6","#,
        "",
    );
    refused_text::<IntrospectionAnswer>("a grant without its execution", &planted);
}

/// rocket-review's fix (a1): a campaign trial carries AT MOST ONE team, the campaign's own, because team routes and
/// team budgets read a session's teams. None is allowed; two are refused, built and decoded.
#[test]
fn a_campaign_trial_carries_at_most_one_team() {
    let with = |teams: Vec<GrantSubject>| {
        LiveSession::campaign_trial(
            reference(PrincipalKind::Machine, CAMPAIGN),
            reference(PrincipalKind::Machine, TRIAL_MACHINE),
            teams,
            TRIAL_EXPIRY,
            grant(5_000_000),
        )
    };
    assert!(with(vec![]).is_ok(), "no team");
    assert!(with(vec![team(TEAM)]).is_ok(), "the campaign's one team");
    assert_eq!(
        with(vec![
            team(TEAM),
            team("b4e3d2c1-0f9e-4b8a-9d7c-6f5e4d3c2b1a")
        ]),
        Err(IntrospectionInvariant::TrialTeams),
        "two teams"
    );
    let golden = fixture(TRIAL_GOLDEN);
    let two = format!(
        r#""teams":[{{"kind":"team","id":"{TEAM}","org":"{ORG}"}},{{"kind":"team","id":"b4e3d2c1-0f9e-4b8a-9d7c-6f5e4d3c2b1a","org":"{ORG}"}}]"#
    );
    let planted = mutate(&golden, r#""teams":[]"#, &two);
    let error = refused_text::<IntrospectionAnswer>("a campaign trial with two teams", &planted);
    assert!(error.contains("at most one team"), "{error}");
}
